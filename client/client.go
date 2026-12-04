// SPDX-License-Identifier: MIT

// Package client is KNX group communication over a link: a KNXnet/IP
// tunnel (package tunnel) or routing (package routing). It writes, reads
// and answers group values, typed with datapoint types (package dpt) or
// raw, and delivers the group telegrams it sees to subscriptions and
// callbacks.
//
//	c, err := client.DialTunnel(ctx, "192.168.1.10")
//	if err != nil { ... }
//	defer c.Close()
//	err = c.GroupWrite(ctx, knx.MustParseGroupAddress("1/2/3"), true)
//	r, err := c.GroupRead(ctx, knx.MustParseGroupAddress("1/2/4"), client.WithDPT("9.001"))
//
// A group read is a request on the bus: no response is guaranteed (no
// device may have the R flag for that address), and several devices may
// answer. GroupRead returns the first response within the deadline;
// GroupReadAll collects all of them during a window.
package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/datasecure"
	"github.com/otfabric/go-knx/dpt"
	"github.com/otfabric/go-knx/internal/guard"
	"github.com/otfabric/go-knx/routing"
	"github.com/otfabric/go-knx/tunnel"
)

// DefaultReadTimeout bounds GroupRead when the context has no deadline.
const DefaultReadTimeout = 3 * time.Second

// DefaultMaxResponses is the number of responses GroupReadAll keeps
// unless WithMaxResponses sets another.
const DefaultMaxResponses = 1000

// DefaultMaxPendingAnswers is the number of answers of a client with
// Data Secure to individually addressed requests (S-A_Sync_Res, the
// answer to a tool request) that wait for the link at a time, unless
// WithMaxPendingAnswers sets another. One goroutine sends them in order,
// each within 5 s; an answer that finds the queue full is dropped.
const DefaultMaxPendingAnswers = 16

// maxAnswersLimit is the largest queue WithMaxPendingAnswers sets.
const maxAnswersLimit = 65536

const answerTimeout = 5 * time.Second

// Link carries cEMI frames: *tunnel.Conn and *routing.Conn implement it.
type Link interface {
	Send(ctx context.Context, f cemi.Frame) error
	Receive(ctx context.Context) (cemi.Frame, error)
	Close() error
}

// Telegram is a group telegram seen on the link. Each subscription,
// OnTelegram callback and read gets its own copy of the frame and the
// value: a consumer may change or keep them.
type Telegram struct {
	Time    time.Time
	Source  knx.IndividualAddress
	Group   knx.GroupAddress
	Service apdu.APCI
	// Value is the data of a write or response (empty for a read).
	Value apdu.GroupValue
	// Frame is the frame, decrypted when it was secured.
	Frame *cemi.LData
	// Secure is set for a telegram received with KNX Data Secure.
	Secure bool
}

// Decode decodes the value with datapoint type id.
func (t Telegram) Decode(id string) (any, error) {
	ty, err := dpt.Lookup(id)
	if err != nil {
		return nil, err
	}
	return ty.Decode(t.Value.Data)
}

// Client is group communication over a link. It owns the link.
type Client struct {
	link   Link
	source knx.IndividualAddress
	prio   knx.Priority
	logger knx.Logger
	secure *datasecure.Table

	mu      sync.Mutex
	subs    map[*Subscription]struct{}
	waiters map[*waiter]struct{}
	hooks   map[int]func(Telegram)
	hookID  int
	err     error
	devices map[knx.IndividualAddress]*Device

	maxAnswers     int              // size of answers
	answers        chan *cemi.LData // answers waiting for the link
	answersDropped atomic.Uint64    // answers that found the queue full

	done   chan struct{}
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

// Option configures a Client.
type Option func(*Client)

// WithSource sets the source address of the telegrams (default 0.0.0,
// which a tunnelling server replaces by the tunnel's address; set it for
// routing).
func WithSource(a knx.IndividualAddress) Option { return func(c *Client) { c.source = a } }

// WithDataSecure secures the group communication with KNX Data Secure:
// telegrams to the table's secured groups are sent as S-A_Data, received
// ones are verified and decrypted, and plain or failing telegrams to
// those groups are dropped. The source address is part of the MAC, so
// telegrams are sent with the client's source (WithSource) or else the
// link's individual address.
func WithDataSecure(t *datasecure.Table) Option { return func(c *Client) { c.secure = t } }

// WithMaxPendingAnswers sets how many answers to individually addressed
// secured requests wait for the link at a time (1 to 65536;
// DefaultMaxPendingAnswers without it). An answer that finds the queue
// full is dropped. A value outside the range keeps the default.
func WithMaxPendingAnswers(n int) Option {
	return func(c *Client) {
		if n >= 1 && n <= maxAnswersLimit {
			c.maxAnswers = n
		}
	}
}

// WithPriority sets the priority of the telegrams (default low).
func WithPriority(p knx.Priority) Option { return func(c *Client) { c.prio = p } }

// WithLogger sets the logger.
func WithLogger(l knx.Logger) Option {
	return func(c *Client) {
		if l != nil {
			c.logger = guard.Logger(l)
		}
	}
}

// New returns a client over link and starts reading it.
func New(link Link, opts ...Option) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{link: link, prio: knx.PriorityLow, logger: knx.NopLogger(), subs: map[*Subscription]struct{}{},
		waiters: map[*waiter]struct{}{}, hooks: map[int]func(Telegram){}, done: make(chan struct{}), cancel: cancel,
		maxAnswers: DefaultMaxPendingAnswers}
	for _, o := range opts {
		o(c)
	}
	c.answers = make(chan *cemi.LData, c.maxAnswers)
	c.wg.Add(1)
	go c.readLoop(ctx)
	if c.secure != nil {
		c.wg.Add(1)
		go c.answerLoop(ctx)
	}
	return c
}

// DialTunnel connects a tunnel to addr and returns a client over it.
func DialTunnel(ctx context.Context, addr string, topts []tunnel.Option, opts ...Option) (*Client, error) {
	t, err := tunnel.Dial(ctx, addr, topts...)
	if err != nil {
		return nil, err
	}
	return New(t, opts...), nil
}

// ListenRouting joins the routing group and returns a client over it.
func ListenRouting(ctx context.Context, ropts []routing.Option, opts ...Option) (*Client, error) {
	r, err := routing.Listen(ctx, ropts...)
	if err != nil {
		return nil, err
	}
	return New(r, opts...), nil
}

// Link returns the link.
func (c *Client) Link() Link { return c.link }

// Done is closed when the client stopped reading: closed, or the link
// failed (Err).
func (c *Client) Done() <-chan struct{} { return c.done }

// Err returns the error the link failed with, nil after Close.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close closes the link and ends the subscriptions.
func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		err = c.link.Close()
		c.cancel()
		c.wg.Wait()
	})
	return err
}

// WriteOption configures a write, response or read.
type WriteOption func(*wopts) error

type wopts struct {
	t       *dpt.Type
	maxResp int
}

// WithMaxResponses sets how many responses GroupReadAll keeps (1 or
// more; DefaultMaxResponses without it). GroupReadAll returns as soon as
// it has that many: a flood of responses does not grow memory.
func WithMaxResponses(n int) WriteOption {
	return func(o *wopts) error {
		if n < 1 {
			return fmt.Errorf("%w: client: max responses %d", knx.ErrInvalidOption, n)
		}
		o.maxResp = n
		return nil
	}
}

// WithDPT sets the datapoint type of the value ("9.001").
func WithDPT(id string) WriteOption {
	return func(o *wopts) error {
		t, err := dpt.Lookup(id)
		if err != nil {
			return err
		}
		o.t = t
		return nil
	}
}

// WithType sets the datapoint type of the value.
func WithType(t *dpt.Type) WriteOption { return func(o *wopts) error { o.t = t; return nil } }

func groupValue(v any, o wopts) (apdu.GroupValue, error) {
	if o.t != nil {
		raw, err := o.t.Encode(v)
		if err != nil {
			return apdu.GroupValue{}, err
		}
		return apdu.GroupValue{Data: raw, Small: o.t.Small()}, nil
	}
	switch x := v.(type) {
	case apdu.GroupValue:
		return x, nil
	case bool:
		if x {
			return apdu.GroupValue{Data: []byte{1}, Small: true}, nil
		}
		return apdu.GroupValue{Data: []byte{0}, Small: true}, nil
	case []byte:
		return apdu.GroupValue{Data: x}, nil
	}
	return apdu.GroupValue{}, fmt.Errorf("%w: client: %T value needs a datapoint type (WithDPT)", knx.ErrInvalidValue, v)
}

func options(opts []WriteOption) (wopts, error) {
	o := wopts{maxResp: DefaultMaxResponses}
	for _, f := range opts {
		if err := f(&o); err != nil {
			return o, err
		}
	}
	return o, nil
}

// GroupWrite sends A_GroupValue_Write of v to g. v is a bool (DPT 1), an
// apdu.GroupValue or []byte (raw), or any value of the type set by
// WithDPT. Over a tunnel it returns once the server confirmed the
// telegram (L_Data.con).
func (c *Client) GroupWrite(ctx context.Context, g knx.GroupAddress, v any, opts ...WriteOption) error {
	o, err := options(opts)
	if err != nil {
		return err
	}
	gv, err := groupValue(v, o)
	if err != nil {
		return err
	}
	tpdu, err := apdu.GroupValueWrite(gv)
	if err != nil {
		return err
	}
	return c.send(ctx, g, tpdu)
}

// GroupRespond sends A_GroupValue_Response of v to g.
func (c *Client) GroupRespond(ctx context.Context, g knx.GroupAddress, v any, opts ...WriteOption) error {
	o, err := options(opts)
	if err != nil {
		return err
	}
	gv, err := groupValue(v, o)
	if err != nil {
		return err
	}
	tpdu, err := apdu.GroupValueResponse(gv)
	if err != nil {
		return err
	}
	return c.send(ctx, g, tpdu)
}

func (c *Client) send(ctx context.Context, g knx.GroupAddress, tpdu []byte) error {
	code := cemi.LDataReq
	if _, routed := c.link.(*routing.Conn); routed {
		code = cemi.LDataInd
	}
	f := cemi.NewGroupFrame(code, c.source, g, c.prio, tpdu)
	if c.secure != nil && c.secure.Secured(g) {
		if f.Source == 0 {
			f.Source = c.ownAddress()
		}
		var err error
		if f, err = c.secure.Outgoing(f); err != nil {
			return err
		}
	}
	return c.link.Send(ctx, f)
}

// Response is an answer to a group read.
type Response struct {
	Telegram
	// Decoded is the value decoded with the WithDPT type (nil without).
	Decoded any
}

type waiter struct {
	g  knx.GroupAddress
	ch chan Telegram
}

// GroupRead sends A_GroupValue_Read to g and returns the first
// A_GroupValue_Response to g before ctx's deadline (DefaultReadTimeout
// without one). It returns an error matching knx.ErrTimeout when no
// device answered, or its request did not reach the link, before the
// deadline; the error matches context.DeadlineExceeded too. With WithDPT
// the value is decoded too.
func (c *Client) GroupRead(ctx context.Context, g knx.GroupAddress, opts ...WriteOption) (Response, error) {
	rs, err := c.read(ctx, g, true, opts)
	if err != nil {
		return Response{}, err
	}
	return rs[0], nil
}

// GroupReadAll sends A_GroupValue_Read to g and returns every response to
// g received during window (possibly none), up to WithMaxResponses
// (DefaultMaxResponses): it returns early once it has that many.
func (c *Client) GroupReadAll(ctx context.Context, g knx.GroupAddress, window time.Duration, opts ...WriteOption) ([]Response, error) {
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	return c.read(ctx, g, false, opts)
}

func (c *Client) read(ctx context.Context, g knx.GroupAddress, first bool, opts []WriteOption) ([]Response, error) {
	o, err := options(opts)
	if err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultReadTimeout)
		defer cancel()
	}
	w := &waiter{g: g, ch: make(chan Telegram, 16)}
	c.mu.Lock()
	c.waiters[w] = struct{}{}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiters, w)
		c.mu.Unlock()
	}()
	if err := c.send(ctx, g, apdu.GroupValueRead()); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, knx.ErrTimeout) {
			err = fmt.Errorf("%w: client: read of %s: %w", knx.ErrTimeout, g, err)
		}
		return nil, err
	}
	var out []Response
	for {
		select {
		case t := <-w.ch:
			r := Response{Telegram: t}
			if o.t != nil {
				v, err := o.t.Decode(t.Value.Data)
				if err != nil {
					return nil, err
				}
				r.Decoded = v
			}
			out = append(out, r)
			if first || len(out) >= o.maxResp {
				return out, nil
			}
		case <-ctx.Done():
			if first {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return nil, fmt.Errorf("%w: client: no response to the read of %s: %w", knx.ErrTimeout, g, ctx.Err())
				}
				return nil, ctx.Err()
			}
			return out, nil
		case <-c.done:
			if err := c.Err(); err != nil {
				return nil, err
			}
			return nil, knx.ErrClosed
		}
	}
}

// OnTelegram calls f, from the client's reader goroutine, for every group
// telegram; it must not block. The returned function removes it.
//
// f may call the methods of the client that do not wait for a telegram
// (Subscribe, OnTelegram, Err, Done, the returned function), but not
// Close: Close waits for the reader, which is running f, so call it from
// another goroutine. A read (GroupRead, GroupReadAll) or a Device request
// made from f gets no answer while f runs. An f that does not return
// normally is stopped there and logged at error level with its stack;
// the reader goes on as if f had returned.
func (c *Client) OnTelegram(f func(Telegram)) (remove func()) {
	c.mu.Lock()
	c.hookID++
	id := c.hookID
	c.hooks[id] = f
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		delete(c.hooks, id)
		c.mu.Unlock()
	}
}

// Subscription receives group telegrams, optionally filtered by group
// address, through a bounded channel. Telegrams that do not fit are
// dropped and counted.
type Subscription struct {
	c       *Client
	filter  map[knx.GroupAddress]bool
	ch      chan Telegram
	mu      sync.Mutex
	dropped uint64
	closed  bool
}

// Subscribe returns a subscription to the telegrams to groups (all when
// empty), with a channel of buffer telegrams (minimum 1).
func (c *Client) Subscribe(buffer int, groups ...knx.GroupAddress) *Subscription {
	if buffer < 1 {
		buffer = 1
	}
	s := &Subscription{c: c, ch: make(chan Telegram, buffer)}
	if len(groups) > 0 {
		s.filter = map[knx.GroupAddress]bool{}
		for _, g := range groups {
			s.filter[g] = true
		}
	}
	c.mu.Lock()
	select {
	case <-c.done:
		s.closed = true
		close(s.ch)
	default:
		c.subs[s] = struct{}{}
	}
	c.mu.Unlock()
	return s
}

// C returns the channel; it is closed by Unsubscribe or when the client
// stops.
func (s *Subscription) C() <-chan Telegram { return s.ch }

// Dropped returns the number of telegrams dropped because the channel was
// full.
func (s *Subscription) Dropped() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

// Unsubscribe ends the subscription and closes its channel.
func (s *Subscription) Unsubscribe() {
	s.c.mu.Lock()
	delete(s.c.subs, s)
	s.c.mu.Unlock()
	s.close()
}

func (s *Subscription) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

func (s *Subscription) deliver(t Telegram) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	select {
	case s.ch <- t:
	default:
		s.dropped++
	}
}

// individual handles an individually addressed frame: with Data Secure,
// an S-A_Sync_Req to the client is answered.
func (c *Client) individual(ctx context.Context, ld *cemi.LData) {
	if c.secure == nil || !datasecure.IsSecure(ld) {
		return
	}
	code := cemi.LDataReq
	if _, routed := c.link.(*routing.Conn); routed {
		code = cemi.LDataInd
	}
	own := c.ownAddress()
	res, err := c.secure.Respond(ld, own, code)
	if err != nil {
		c.logger.Debugf("client: S-A_Sync from %s: %v", ld.Source, err)
		return
	}
	if res == nil {
		plain, err := c.secure.OpenTool(ld, own)
		if err != nil {
			c.logger.Debugf("client: tool access from %s: %v", ld.Source, err)
			return
		}
		if plain == nil {
			return
		}
		res = c.toolRequest(ctx, plain, code)
		if res == nil {
			return
		}
		if res, err = c.secure.SealTool(res); err != nil {
			c.logger.Debugf("client: tool response to %s: %v", ld.Source, err)
			return
		}
	}
	select {
	case c.answers <- res:
	default:
		c.answersDropped.Add(1)
		c.logger.Debugf("client: answer to %s dropped: %d answers wait for the link", ld.Source, cap(c.answers))
	}
}

// answerLoop sends the queued answers, one at a time and in order, each
// within answerTimeout. It ends with the reader: on Close or when the
// link failed.
func (c *Client) answerLoop(ctx context.Context) {
	defer c.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.done:
			return
		case res := <-c.answers:
			sctx, cancel := context.WithTimeout(ctx, answerTimeout)
			err := c.link.Send(sctx, res)
			cancel()
			if err != nil {
				c.logger.Debugf("client: answer to %s: %v", knx.IndividualAddress(res.Destination), err)
			}
		}
	}
}

// Group object diagnostics (interface object type 9, PID 66), the
// surrogate service a tool such as Calimero uses to have a device send a
// secured group telegram: the command data observed from Calimero tools
// 3.0-M1 is reserved(1) | command(1, 01 write) | mode(1) | group(2) |
// value; the client answers with return code 0 and the first two octets.
// The layout comes from observation, not from the specification.
const (
	objectGroupObjectTable = 9
	pidGODiagnostics       = 66
	goDiagWrite            = 0x01
	returnSuccess          = 0x00
	returnCommandInvalid   = 0xF2
)

// toolRequest answers a decrypted tool request (A_FunctionPropertyExt
// _Command for group object diagnostics); nil for other requests. A group
// telegram the client sends for a tool is also delivered to its own
// subscribers.
func (c *Client) toolRequest(ctx context.Context, plain *cemi.LData, code cemi.MessageCode) *cemi.LData {
	t, err := apdu.Parse(plain.TPDU)
	if err != nil || t.APCI != apdu.FunctionPropertyExtCommandService || len(t.Data) < 5 {
		c.logger.Debugf("client: tool request from %s not served: % X", plain.Source, plain.TPDU)
		return nil
	}
	objType := uint16(t.Data[0])<<8 | uint16(t.Data[1])
	pid := uint16(t.Data[3]&0x0F)<<8 | uint16(t.Data[4])
	in := t.Data[5:]
	ret := byte(returnCommandInvalid)
	var out []byte
	if objType == objectGroupObjectTable && pid == pidGODiagnostics && len(in) >= 6 && in[1] == goDiagWrite {
		g := knx.GroupAddress(uint16(in[3])<<8 | uint16(in[4]))
		v := apdu.GroupValue{Data: append([]byte(nil), in[5:]...)}
		c.logger.Debugf("client: group object diagnostics from %s: write % X to %s", plain.Source, v.Data, g)
		tpdu, err := apdu.GroupValueWrite(v)
		if err == nil {
			err = c.send(ctx, g, tpdu)
		}
		if err == nil {
			ret = returnSuccess
			// The telegram is on the bus: the client's own subscribers see
			// it like any other (the link does not return own frames).
			f := cemi.NewGroupFrame(cemi.LDataInd, c.ownAddress(), g, c.prio, tpdu)
			c.deliver(Telegram{Time: time.Now(), Source: f.Source, Group: g, Service: apdu.GroupValueWriteService, Value: v, Frame: f, Secure: c.secure.Secured(g)})
		} else {
			c.logger.Debugf("client: group object diagnostics write: %v", err)
		}
		out = in[:2]
	}
	resp := append([]byte{byte(apdu.FunctionPropertyExtStateResponseService >> 8), byte(apdu.FunctionPropertyExtStateResponseService & 0xFF)}, t.Data[:5]...)
	resp = append(append(resp, ret), out...)
	return cemi.NewIndividualFrame(code, knx.IndividualAddress(plain.Destination), plain.Source, knx.PrioritySystem, resp)
}

// ownAddress is the source of the client's telegrams: WithSource, else
// the link's individual address.
func (c *Client) ownAddress() knx.IndividualAddress {
	if c.source != 0 {
		return c.source
	}
	if a, ok := c.link.(interface{ IndividualAddress() knx.IndividualAddress }); ok {
		return a.IndividualAddress()
	}
	return 0
}

func (c *Client) readLoop(ctx context.Context) {
	defer c.wg.Done()
	defer func() {
		c.mu.Lock()
		subs := c.subs
		c.subs = map[*Subscription]struct{}{}
		close(c.done)
		c.mu.Unlock()
		for s := range subs {
			s.close()
		}
	}()
	for {
		f, err := c.link.Receive(ctx)
		if err != nil {
			if !errors.Is(err, knx.ErrClosed) && !errors.Is(err, context.Canceled) {
				c.mu.Lock()
				c.err = err
				c.mu.Unlock()
			}
			return
		}
		ld, ok := f.(*cemi.LData)
		if !ok || ld.MsgCode == cemi.LDataCon {
			continue
		}
		g, ok := ld.Group()
		if !ok {
			if !c.deliverDevice(ld) {
				c.individual(ctx, ld)
			}
			continue
		}
		secured := false
		if c.secure != nil {
			secured = datasecure.IsSecure(ld)
			if ld, err = c.secure.Incoming(ld); err != nil {
				c.logger.Debugf("client: drop telegram to %s: %v", g, err)
				continue
			}
		}
		svc, v, err := apdu.ParseGroupValue(ld.TPDU)
		if err != nil {
			continue
		}
		c.deliver(Telegram{Time: time.Now(), Source: ld.Source, Group: g, Service: svc, Value: v, Frame: ld, Secure: secured})
	}
}

// deliver hands a group telegram to the subscriptions, hooks and pending
// reads. Each gets its own copy of the frame and the value; the last one
// gets t itself, which nothing else holds.
func (c *Client) deliver(t Telegram) {
	c.mu.Lock()
	subs := make([]*Subscription, 0, len(c.subs))
	for s := range c.subs {
		if s.filter == nil || s.filter[t.Group] {
			subs = append(subs, s)
		}
	}
	hooks := make([]func(Telegram), 0, len(c.hooks))
	for _, h := range c.hooks {
		hooks = append(hooks, h)
	}
	var waiters []*waiter
	if t.Service == apdu.GroupValueResponseService {
		for w := range c.waiters {
			if w.g == t.Group {
				waiters = append(waiters, w)
			}
		}
	}
	left := len(subs) + len(hooks) + len(waiters)
	next := func() Telegram {
		if left--; left == 0 {
			return t
		}
		return t.clone()
	}
	for _, w := range waiters {
		select {
		case w.ch <- next():
		default:
		}
	}
	c.mu.Unlock()
	for _, s := range subs {
		s.deliver(next())
	}
	// The application's code runs with no lock held; a call that does
	// not return normally is logged and the reader goes on.
	for _, h := range hooks {
		tc := next()
		guard.Report(c.logger, guard.Run("client.OnTelegram", func() { h(tc) }))
	}
}

// clone returns t with its own copy of the frame and the value.
func (t Telegram) clone() Telegram {
	if t.Frame != nil {
		t.Frame = t.Frame.Clone()
	}
	t.Value.Data = bytes.Clone(t.Value.Data)
	return t
}
