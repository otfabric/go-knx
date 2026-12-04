// SPDX-License-Identifier: MIT

package server_test

// Telegrams over UDP are decided and distributed off the read loop, on a
// lane per tunnelling connection or routing sender, in order, within a
// budget and a deadline; the logger, the metrics and the event hook are
// called off it too: rows C1, C5 and C7 of TESTING.md. Every wait is for
// an event, under a bound (wait) that only a defect reaches.

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/internal/leak"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/server"
	"github.com/otfabric/go-knx/tunnel"
)

// laneClient is a tunnelling client over UDP whose socket acknowledges
// the server's TUNNELLING_REQUESTs at once and keeps their frames.
type laneClient struct {
	*raw
	frames chan *cemi.LData
}

func newLaneClient(t *testing.T, s *server.Server) *laneClient {
	t.Helper()
	c := &laneClient{raw: newRaw(t, s), frames: make(chan *cemi.LData, 64)}
	c.p.Handle(func(p *fakeknx.Peer, d fakeknx.Datagram) bool {
		req, ok := d.Msg.(*knxnetip.TunnellingRequest)
		if !ok {
			return false
		}
		p.Send(d.From, &knxnetip.TunnellingAck{Channel: req.Channel, Seq: req.Seq})
		if f, err := cemi.Parse(req.CEMI); err == nil {
			if ld, ok := f.(*cemi.LData); ok {
				c.frames <- ld
			}
		}
		return true
	})
	return c
}

func dialLaneClient(t *testing.T, s *server.Server) *laneClient {
	t.Helper()
	c := newLaneClient(t, s)
	if resp := c.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("connect: %s", resp.Status)
	}
	return c
}

// send sends a group write of v with sequence seq and waits for its
// TUNNELLING_ACK: the read loop has read it.
func (c *laneClient) send(seq, v uint8) {
	c.t.Helper()
	c.request(seq, write(ga, v))
	if ack, _ := fakeknx.Expect[*knxnetip.TunnellingAck](c.p, wait); ack.Seq != seq {
		c.t.Fatalf("ack of sequence %d, want %d", ack.Seq, seq)
	}
}

// next returns the next frame from the server with message code code;
// frames with other codes are skipped.
func (c *laneClient) next(code cemi.MessageCode) *cemi.LData {
	c.t.Helper()
	for {
		f := recv(c.t, c.frames, "a frame of "+code.String())
		if f.MsgCode == code {
			return f
		}
	}
}

// confirm returns whether the next L_Data.con is positive.
func (c *laneClient) confirm() bool {
	c.t.Helper()
	return c.next(cemi.LDataCon).Ctrl1&cemi.Ctrl1ConfirmError == 0
}

// C1 and C5 over UDP: while a TelegramAuthorizer holds a telegram of one
// tunnel, the read loop goes on reading: that tunnel's next telegrams are
// acknowledged and wait, past laneWaiting they get a negative L_Data.con
// at once; another tunnel's telegrams are confirmed and distributed, a
// description and a CONNECT_REQUEST are answered. Released, the held
// tunnel's telegrams are decided, distributed and confirmed in their
// order.
func TestTelegramDecisionKeepsOthersServed(t *testing.T) {
	leak.Check(t)
	server.SetTelegramDecisionTimeout(t, time.Hour)
	release := make(chan struct{})
	entered := make(chan byte, 16)
	var held atomic.Int32
	held.Store(-1)
	ev := newEvents()
	s, _ := start(t, server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(ctx context.Context, req server.TelegramRequest) error {
		if int32(req.Channel) != held.Load() {
			return nil
		}
		entered <- lastOctet(req.Frame)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}))
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	a, b := dialLaneClient(t, s), dialLaneClient(t, s)
	held.Store(int32(a.ch))

	a.send(0, 1)
	if v := recv(t, entered, "the decision"); v != 1 {
		t.Fatalf("decided %d, want 1", v)
	}
	// The next telegrams of a are read and wait on its lane, in order.
	for seq := uint8(1); seq <= server.LaneWaiting; seq++ {
		a.send(seq, seq+1)
	}
	// One more is refused at once: a negative L_Data.con.
	a.send(server.LaneWaiting+1, 99)
	if a.confirm() {
		t.Fatal("a telegram past the lane's queue was confirmed")
	}
	if e := ev.wait(t, server.EventTelegramRefused); e.Err == nil || e.Channel != a.ch {
		t.Fatalf("event %+v", e)
	}

	// Meanwhile the other tunnel is served, and so are a description and
	// a connect.
	b.send(0, 9)
	if !b.confirm() {
		t.Fatal("the other tunnel's telegram refused while one is decided")
	}
	if f := a.next(cemi.LDataInd); lastOctet(f) != 9 {
		t.Fatalf("a got %v, want the other tunnel's telegram", f)
	}
	if friendlyName(t, s) == "" {
		t.Fatal("no description while a telegram is decided")
	}
	if resp := newRaw(t, s).connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoMoreConnections {
		t.Fatalf("a third connect: %s, want %s (two tunnelling addresses)", resp.Status, knxnetip.StatusNoMoreConnections)
	}

	close(release)
	for v := byte(1); v <= server.LaneWaiting+1; v++ {
		if v > 1 {
			if got := recv(t, entered, "a decision"); got != v {
				t.Fatalf("decided %d, want %d", got, v)
			}
		}
		if !a.confirm() {
			t.Fatalf("telegram %d refused after the release", v)
		}
		if f := b.next(cemi.LDataInd); lastOctet(f) != v {
			t.Fatalf("b got %d, want %d: the order of a's telegrams", lastOctet(f), v)
		}
	}
}

// C7: a telegram decision's context ends at its deadline; an allow
// returned after it refuses (a negative L_Data.con, an
// EventTelegramRefused wrapping context.DeadlineExceeded) and distributes
// nothing; the next telegram is decided on its own. Over UDP and TCP.
func TestTelegramDecisionDeadline(t *testing.T) {
	for _, overTCP := range []bool{false, true} {
		name := "udp"
		if overTCP {
			name = "tcp"
		}
		t.Run(name, func(t *testing.T) {
			leak.Check(t)
			const timeout = 100 * time.Millisecond
			server.SetTelegramDecisionTimeout(t, timeout)
			type seen struct {
				deadline, started time.Time
				ok                bool
			}
			got := make(chan seen, 1)
			var late atomic.Bool
			late.Store(true)
			ev := newEvents()
			s, _ := start(t, server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(ctx context.Context, _ server.TelegramRequest) error {
				if !late.Load() {
					return nil
				}
				d, ok := ctx.Deadline()
				got <- seen{deadline: d, ok: ok, started: time.Now()}
				<-ctx.Done()
				return nil // an allow after the deadline
			}))
			var taps atomic.Int32
			defer s.Subscribe(func(server.Telegram) { taps.Add(1) })()
			opts := []tunnel.Option{tunnel.WithConfirm(true, wait)}
			if overTCP {
				opts = append(opts, tunnel.WithTCP())
			}
			c := dialTunnel(t, s, opts...)

			err := c.Send(ctx(t), write(ga, 1))
			sn := recv(t, got, "the decision")
			if !errors.Is(err, knx.ErrNotConfirmed) {
				t.Fatalf("Send of a late allow: %v, want knx.ErrNotConfirmed", err)
			}
			if !sn.ok || sn.deadline.Sub(sn.started) > timeout {
				t.Fatalf("the decision's context has deadline %v (set %v), want at most %v after it started", sn.deadline, sn.ok, timeout)
			}
			if e := ev.wait(t, server.EventTelegramRefused); !errors.Is(e.Err, context.DeadlineExceeded) {
				t.Fatalf("event %+v, want a refusal past the deadline", e)
			}
			if n := taps.Load(); n != 0 {
				t.Fatalf("%d telegrams distributed after a late allow", n)
			}
			late.Store(false)
			if err := c.Send(ctx(t), write(ga, 2)); err != nil {
				t.Fatalf("the next telegram: %v", err)
			}
		})
	}
}

// C1 and C5 for routing: while a TelegramAuthorizer holds an indication
// of one routing sender, the read loop goes on: a tunnel's telegrams are
// confirmed and a CONNECT_REQUEST is answered. The sender's next
// indications wait on its lane, past laneWaiting they are discarded and
// counted (OnDropped "routing_decisions"); another sender's indication is
// decided. Released, the held sender's indications are distributed in
// their order.
func TestRoutingDecisionKeepsOthersServed(t *testing.T) {
	leak.Check(t)
	server.SetTelegramDecisionTimeout(t, time.Hour)
	release := make(chan struct{})
	var heldPort atomic.Int32
	entered := make(chan byte, 16)
	s, m, _, local := startRouter(t, server.WithTelegramAuthorizer(func(ctx context.Context, req server.TelegramRequest) error {
		if req.Origin != server.FromRouting {
			return nil
		}
		entered <- lastOctet(req.Frame)
		if int32(req.Remote.Port()) == heldPort.Load() {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return nil
	}))
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	c := dialLaneClient(t, s)
	sender, other := fakeknx.Listen(t), fakeknx.Listen(t)
	heldPort.Store(int32(sender.Addr().Port()))

	sender.Send(local, &knxnetip.RoutingIndication{CEMI: indication(1, 6)})
	if v := recv(t, entered, "the decision"); v != 1 {
		t.Fatalf("decided %d, want 1", v)
	}
	for v := byte(2); v <= server.LaneWaiting+1; v++ {
		sender.Send(local, &knxnetip.RoutingIndication{CEMI: indication(v, 6)})
	}
	sender.Send(local, &knxnetip.RoutingIndication{CEMI: indication(99, 6)})
	m.waitDrop(t, "routing_decisions")

	// The read loop serves meanwhile: a tunnel's telegram, a connect,
	// and another sender's indication.
	c.send(0, 7)
	if !c.confirm() {
		t.Fatal("a tunnel's telegram refused while an indication is decided")
	}
	if resp := newRaw(t, s).connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("connect while an indication is decided: %s", resp.Status)
	}
	other.Send(local, &knxnetip.RoutingIndication{CEMI: indication(50, 6)})
	if v := recv(t, entered, "the other sender's decision"); v != 50 {
		t.Fatalf("decided %d, want the other sender's 50", v)
	}
	if f := c.next(cemi.LDataInd); lastOctet(f) != 50 {
		t.Fatalf("got %v, want the other sender's indication", f)
	}

	close(release)
	for v := byte(1); v <= server.LaneWaiting+1; v++ {
		if f := c.next(cemi.LDataInd); lastOctet(f) != v {
			t.Fatalf("got %d, want %d: the order of the sender's indications", lastOctet(f), v)
		}
	}
	// The discarded indication was never decided.
	for range server.LaneWaiting {
		if v := recv(t, entered, "a decision"); v == 99 {
			t.Fatal("a discarded indication was decided")
		}
	}
}

// blockingObservers is a knx.Logger, knx.Metrics and event hook that block
// until release once armed.
type blockingObservers struct {
	knx.NopMetrics
	armed   atomic.Bool
	entered chan string
	release chan struct{}
}

func (b *blockingObservers) block(what string) {
	if !b.armed.Load() {
		return
	}
	select {
	case b.entered <- what:
	default:
	}
	<-b.release
}

func (b *blockingObservers) Debugf(string, ...any) { b.block("logger") }
func (b *blockingObservers) Infof(string, ...any)  { b.block("logger") }
func (b *blockingObservers) Warnf(string, ...any)  { b.block("logger") }
func (b *blockingObservers) Errorf(string, ...any) { b.block("logger") }
func (b *blockingObservers) OnFrameReceived(net.Addr, uint16, int) {
	b.block("metrics")
}
func (b *blockingObservers) event(server.Event) { b.block("event hook") }

// C1 for the observers: a knx.Logger, a knx.Metrics and an event hook
// that block do not hold the read loop: tunnels are served and a connect
// and a description are answered while they block.
func TestObserversOffTheReadLoop(t *testing.T) {
	leak.Check(t)
	o := &blockingObservers{entered: make(chan string, 1), release: make(chan struct{})}
	s, err := server.New(server.WithListenAddr("127.0.0.1:0"), server.WithDiscovery(false), server.WithTunnelAddresses(slot1, slot2),
		server.WithLogger(o), server.WithMetrics(o), server.WithEvents(o.event))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	t.Cleanup(func() { close(o.release) })
	a := dialLaneClient(t, s)

	o.armed.Store(true)
	a.send(0, 1)
	recv(t, o.entered, "a blocked observer")
	if !a.confirm() {
		t.Fatal("a telegram refused while an observer blocks")
	}
	a.send(1, 2)
	if !a.confirm() {
		t.Fatal("a second telegram refused while an observer blocks")
	}
	if friendlyName(t, s) == "" {
		t.Fatal("no description while an observer blocks")
	}
	if resp := newRaw(t, s).connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("connect while an observer blocks: %s", resp.Status)
	}
}

// A host with more tunnelling connections than its share of the lanes
// (here 4, from 127.0.0.1) sends ordinary telegrams on all of them at
// once, each client waiting for its L_Data.con, through a quick
// TelegramAuthorizer: none is refused. The share makes a lane wait for its
// source's turn while the budget has room; it refuses only when the
// budget is full.
func TestTelegramShareRefusesNoOrdinaryTraffic(t *testing.T) {
	leak.Check(t)
	const conns, telegrams = 4, 25
	var asked atomic.Int32
	s, _ := start(t, server.WithTunnelAddresses(addrs(conns)...), server.WithTelegramAuthorizer(func(context.Context, server.TelegramRequest) error {
		asked.Add(1)
		return nil
	}))
	var taps atomic.Int32
	defer s.Subscribe(func(server.Telegram) { taps.Add(1) })()
	clients := make([]*tunnel.Conn, conns)
	for i := range clients {
		clients[i] = dialTunnel(t, s)
	}
	errs := make(chan error, conns*telegrams)
	done := make(chan struct{})
	for i, c := range clients {
		go func() {
			defer func() { done <- struct{}{} }()
			for v := range telegrams {
				if err := c.Send(ctx(t), write(ga, byte(i*telegrams+v))); err != nil {
					errs <- err
				}
			}
		}()
	}
	for range conns {
		recv(t, done, "a client's telegrams")
	}
	close(errs)
	for err := range errs {
		t.Errorf("an ordinary telegram refused: %v", err)
	}
	if n := asked.Load(); n != conns*telegrams {
		t.Fatalf("the TelegramAuthorizer was asked %d times, want %d", n, conns*telegrams)
	}
	eventually(t, "the telegrams distributed", func() bool { return taps.Load() == conns*telegrams })
}
