// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/device"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/internal/leak"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/mgmt"
	"github.com/otfabric/go-knx/secure"
	"github.com/otfabric/go-knx/server"
	"github.com/otfabric/go-knx/tunnel"
)

type netAddr = net.Addr

// events records the events of a server (WithEvents).
type events struct {
	mu   sync.Mutex
	list []server.Event
	ch   chan server.Event
}

func newEvents() *events { return &events{ch: make(chan server.Event, 1024)} }

func (e *events) hook(ev server.Event) {
	e.mu.Lock()
	e.list = append(e.list, ev)
	e.mu.Unlock()
	select {
	case e.ch <- ev:
	default:
	}
}

// wait returns the next event of kind; events of other kinds before it
// are skipped.
func (e *events) wait(t testing.TB, kind server.EventKind) server.Event {
	t.Helper()
	deadline := time.After(wait)
	for {
		select {
		case ev := <-e.ch:
			if ev.Kind == kind {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %s", kind)
		}
	}
}

// count returns the number of events of kind so far.
func (e *events) count(kind server.EventKind) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, ev := range e.list {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

// friendlyName asks s for its description and returns the friendly name.
func friendlyName(t *testing.T, s *server.Server) string {
	t.Helper()
	p := fakeknx.Listen(t)
	p.Send(addrOf(s), &knxnetip.DescriptionRequest{Control: p.HPAI()})
	resp, _ := fakeknx.Expect[*knxnetip.DescriptionResponse](p, wait)
	for _, d := range resp.DIBs {
		if di, ok := d.(knxnetip.DeviceInfo); ok {
			return di.Name
		}
	}
	t.Fatal("no DEVICE_INFO")
	return ""
}

// confirmed returns the L_Data.con of the client's last telegram: true
// when positive. Frames other than confirmations are returned in other.
func (r *raw) confirmed(other *[]*cemi.LData) bool {
	r.t.Helper()
	for {
		f := r.nextFrame()
		if f.MsgCode == cemi.LDataCon {
			return f.Ctrl1&cemi.Ctrl1ConfirmError == 0
		}
		if other != nil {
			*other = append(*other, f)
		}
	}
}

func TestConnectAuthorizerRefuses(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	var asked []server.ConnectRequest
	var mu sync.Mutex
	s, _ := start(t, server.WithEvents(ev.hook), server.WithConnectAuthorizer(func(_ context.Context, req server.ConnectRequest) error {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, req)
		switch len(asked) {
		case 1:
			return errors.New("not this client")
		case 2:
			return &knxnetip.StatusError{Service: knxnetip.ConnectResponseType, Status: knxnetip.StatusNoMoreConnections}
		case 3:
			// E_NO_ERROR does not select a refusal: the default is taken.
			return &knxnetip.StatusError{Status: knxnetip.StatusNoError}
		}
		return nil
	}))
	r := newRaw(t, s)
	want := []knxnetip.Status{knxnetip.StatusAuthorisationError, knxnetip.StatusNoMoreConnections, knxnetip.StatusAuthorisationError}
	for i, st := range want {
		resp := r.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer))
		if resp.Status != st {
			t.Fatalf("connect %d: %s, want %s", i+1, resp.Status, st)
		}
		e := ev.wait(t, server.EventConnectRefused)
		if e.Status != st || e.Err == nil || e.Conn != 0 || e.Remote != r.p.Addr() || e.ConnectionKind != server.KindTunnel || e.TCP {
			t.Fatalf("event %+v", e)
		}
	}
	if n := len(s.Connections()); n != 0 {
		t.Fatalf("%d connections after refusals", n)
	}
	// The fourth is allowed.
	if resp := r.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("allowed connect: %s", resp.Status)
	}
	e := ev.wait(t, server.EventConnected)
	conns := s.Connections()
	if len(conns) != 1 || e.Conn == 0 || e.Conn != conns[0].ID || e.Channel != r.ch || conns[0].Kind != server.KindTunnel {
		t.Fatalf("event %+v, connections %+v", e, conns)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, req := range asked {
		if req.Kind != server.KindTunnel || req.Remote != r.p.Addr() || req.TCP || req.Secure || req.User != 0 || req.Address != 0 {
			t.Errorf("request %+v", req)
		}
	}
}

// TestConnectAuthorizerInput: the request of each kind of connection,
// over UDP and TCP, with the address of an extended CRI.
func TestConnectAuthorizerInput(t *testing.T) {
	reqs := make(chan server.ConnectRequest, 8)
	s, _ := start(t, server.WithConcurrentBusmonitor(true), server.WithTunnelAddresses(slot1, slot2, knx.MustParseIndividualAddress("1.1.12")), server.WithConnectAuthorizer(func(_ context.Context, req server.ConnectRequest) error {
		reqs <- req
		return nil
	}))
	r := newRaw(t, s)
	cri := knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)
	cri.HasAddress, cri.Address = true, slot2
	if resp := r.connect(cri); resp.Status != knxnetip.StatusNoError || resp.CRD.Address != slot2 {
		t.Fatalf("connect: %+v", resp)
	}
	if req := recv(t, reqs, "the request"); req.Kind != server.KindTunnel || req.Address != slot2 || req.TCP {
		t.Fatalf("request %+v", req)
	}
	r2 := newRaw(t, s)
	r2.connect(knxnetip.TunnelCRI(knxnetip.TunnelBusmonitor))
	if req := recv(t, reqs, "the request"); req.Kind != server.KindBusmonitor {
		t.Fatalf("request %+v", req)
	}
	r3 := newRaw(t, s)
	r3.connect(knxnetip.CRI{Type: knxnetip.DeviceManagementConnection})
	if req := recv(t, reqs, "the request"); req.Kind != server.KindDeviceManagement {
		t.Fatalf("request %+v", req)
	}
	// Over TCP.
	c := dialTunnel(t, s, tunnel.WithTCP())
	if req := recv(t, reqs, "the request"); !req.TCP || req.Kind != server.KindTunnel || !req.Remote.Addr().IsLoopback() {
		t.Fatalf("request %+v", req)
	}
	// A telegram reaches the tunnel, not the device management
	// connection.
	groupWrite(t, c, 1)
	fakeknx.Expect[*knxnetip.TunnellingRequest](r.p, wait)
	fakeknx.ExpectNone[*knxnetip.TunnellingRequest](r3.p, 200*time.Millisecond)
}

// TestConnectAuthorizerFailureRefuses: a decision that panics or calls
// runtime.Goexit refuses, and the server goes on serving.
func TestConnectAuthorizerFailureRefuses(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	var n atomic.Int32
	s, _ := start(t, server.WithEvents(ev.hook), server.WithConnectAuthorizer(func(context.Context, server.ConnectRequest) error {
		switch n.Add(1) {
		case 1:
			panic("decision")
		case 2:
			runtime.Goexit()
		}
		return nil
	}))
	r := newRaw(t, s)
	for i := range 2 {
		if resp := r.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusAuthorisationError {
			t.Fatalf("connect %d: %s", i+1, resp.Status)
		}
		if e := ev.wait(t, server.EventConnectRefused); !errors.Is(e.Err, server.ErrDecisionFailed) {
			t.Fatalf("event %+v", e)
		}
	}
	if resp := r.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("connect after the failures: %s", resp.Status)
	}
	if friendlyName(t, s) == "" {
		t.Fatal("no description after the failures")
	}
}

// TestConnectAuthorizerLateAfterClose: a decision that blocks until the
// server closes and then allows refuses: no connection opens, and the
// refusal is ErrDecisionEnded.
func TestConnectAuthorizerLateAfterClose(t *testing.T) {
	for _, overTCP := range []bool{false, true} {
		name := "udp"
		if overTCP {
			name = "tcp"
		}
		t.Run(name, func(t *testing.T) {
			leak.Check(t)
			ev := newEvents()
			entered := make(chan struct{})
			opened := make(chan struct{}, 1)
			s, _ := start(t, server.WithConnectAuthorizer(func(ctx context.Context, _ server.ConnectRequest) error {
				close(entered)
				<-ctx.Done()
				return nil
			}), server.WithEvents(func(e server.Event) {
				ev.hook(e)
				if e.Kind == server.EventConnected {
					opened <- struct{}{}
				}
			}))
			if overTCP {
				c := dialTCPPlain(t, s)
				c.write(&knxnetip.ConnectRequest{Control: knxnetip.TCPHPAI(), Data: knxnetip.TCPHPAI(), CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)})
			} else {
				r := newRaw(t, s)
				r.p.Send(r.srv, &knxnetip.ConnectRequest{Control: r.p.HPAI(), Data: r.p.HPAI(), CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)})
			}
			recv(t, entered, "the decision")
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if e := ev.wait(t, server.EventConnectRefused); !errors.Is(e.Err, server.ErrDecisionEnded) || !errors.Is(e.Err, knx.ErrClosed) {
				t.Fatalf("event %+v", e)
			}
			select {
			case <-opened:
				t.Fatal("a connection opened after Close")
			default:
			}
		})
	}
}

// tcpPlain is a hand-driven client over TCP.
type tcpPlain struct{ *rawSecure }

func dialTCPPlain(t *testing.T, s *server.Server) tcpPlain {
	t.Helper()
	return tcpPlain{dialSecure(t, addrOf(s).String())}
}

// sweepTelegrams are telegrams of each kind a tunnelling client can send:
// group services to a group a device has, management services to the
// server's own device (one writes its friendly name), and a broadcast.
func sweepTelegrams() []*cemi.LData {
	dev := knx.MustParseIndividualAddress("15.15.0")
	read := apdu.GroupValueRead()
	resp, _ := apdu.GroupValueResponse(apdu.GroupValue{Data: []byte{7}})
	name := mgmt.Property{Object: 2, PID: 76, Count: 4, Start: 1, Data: []byte("evil")}
	tdata := apdu.TPCI{Kind: apdu.TData}
	individual := func(tpdu []byte) *cemi.LData {
		return cemi.NewIndividualFrame(cemi.LDataReq, 0, dev, knx.PrioritySystem, tpdu)
	}
	broadcast := cemi.NewGroupFrame(cemi.LDataReq, 0, 0, knx.PrioritySystem, apdu.TPDU{APCI: apdu.IndividualAddressReadService}.Bytes())
	return []*cemi.LData{
		write(ga, 1),
		cemi.NewGroupFrame(cemi.LDataReq, 0, ga, knx.PriorityLow, read),
		cemi.NewGroupFrame(cemi.LDataReq, 0, ga, knx.PriorityLow, resp),
		individual(name.TPDU(tdata, apdu.PropertyValueWriteService)),
		individual(mgmt.Property{Object: 2, PID: 76, Count: 1, Start: 1}.TPDU(tdata, apdu.PropertyValueReadService)),
		individual(apdu.TPDU{TPCI: tdata, APCI: apdu.DeviceDescriptorReadService}.Bytes()),
		individual(apdu.TPDU{TPCI: apdu.TPCI{Kind: apdu.TConnect}}.Bytes()),
		broadcast,
	}
}

// TestTelegramAuthorizerRefuseAllSweep: a decision that refuses every
// telegram is asked once for each, and none has an effect: each is
// confirmed negatively, no other client, tap or device gets it, the
// server's own device answers none and keeps its friendly name.
func TestTelegramAuthorizerRefuseAllSweep(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	var asked atomic.Int32
	s, _ := start(t, server.WithName("go-knx server"), server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(context.Context, server.TelegramRequest) error {
		asked.Add(1)
		return errors.New("refused")
	}))
	var taps atomic.Int32
	s.Subscribe(func(server.Telegram) { taps.Add(1) })
	d := device.New("actuator", knx.MustParseIndividualAddress("1.1.1"))
	obj, err := device.NewGroupObject("switch", "1.001", "CRWTU", ga.String())
	if err != nil {
		t.Fatal(err)
	}
	d.Add(obj)
	s.AddDevice(d)
	other := dialTunnel(t, s)
	r := dialRaw(t, s)
	frames := sweepTelegrams()
	for i, f := range frames {
		r.request(uint8(i), f)
		var extra []*cemi.LData
		if r.confirmed(&extra) {
			t.Fatalf("telegram %d confirmed positively", i)
		}
		if len(extra) != 0 {
			t.Fatalf("telegram %d: the server sent %v", i, extra)
		}
		if e := ev.wait(t, server.EventTelegramRefused); e.Err == nil || e.Frame == nil || e.Origin != server.FromTunnel || e.Channel != r.ch {
			t.Fatalf("event %+v", e)
		}
	}
	if n := int(asked.Load()); n != len(frames) {
		t.Fatalf("asked %d times for %d telegrams", n, len(frames))
	}
	noFrame(t, other)
	if n := taps.Load(); n != 0 {
		t.Fatalf("Subscribe saw %d telegrams", n)
	}
	if _, ok := obj.Raw(); ok {
		t.Fatal("the device's object has a value")
	}
	if name := friendlyName(t, s); name != "go-knx server" {
		t.Fatalf("friendly name %q", name)
	}
	if n := ev.count(server.EventTelegramAllowed); n != 0 {
		t.Fatalf("%d allowed events", n)
	}
}

// TestTelegramAuthorizerAllows: an allowed telegram is distributed; the
// request describes it, and changing it changes nothing.
func TestTelegramAuthorizerAllows(t *testing.T) {
	ev := newEvents()
	reqs := make(chan server.TelegramRequest, 4)
	s, _ := start(t, server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(_ context.Context, req server.TelegramRequest) error {
		reqs <- req
		req.Frame.Destination = 0x0101 // a description: no effect
		req.Frame.TPDU[len(req.Frame.TPDU)-1] = 9
		return nil
	}))
	other := dialTunnel(t, s)
	r := dialRaw(t, s)
	r.request(0, write(ga, 1))
	if !r.confirmed(nil) {
		t.Fatal("negative confirmation")
	}
	f := receive(t, other)
	if g, ok := f.Group(); !ok || g != ga || lastOctet(f) != 1 {
		t.Fatalf("delivered %v", f)
	}
	req := recv(t, reqs, "the request")
	conns := s.Connections()
	var id uint64
	for _, c := range conns {
		if c.Channel == r.ch {
			id = c.ID
		}
	}
	if req.Origin != server.FromTunnel || req.Channel != r.ch || req.Conn != id || req.Remote != r.p.Addr() || req.Frame.Source != r.addr || req.Secure {
		t.Fatalf("request %+v", req)
	}
	e := ev.wait(t, server.EventTelegramAllowed)
	if e.Conn != id || e.Err != nil || e.Frame == nil || e.Frame.Destination != uint16(ga) {
		t.Fatalf("event %+v", e)
	}
}

// TestTelegramAuthorizerFailureRefuses: a decision that panics or calls
// runtime.Goexit refuses the telegram, and the connection and the
// server go on.
func TestTelegramAuthorizerFailureRefuses(t *testing.T) {
	leak.Check(t)
	var n atomic.Int32
	ev := newEvents()
	s, _ := start(t, server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(context.Context, server.TelegramRequest) error {
		switch n.Add(1) {
		case 1:
			panic("decision")
		case 2:
			runtime.Goexit()
		}
		return nil
	}))
	other := dialTunnel(t, s)
	r := dialRaw(t, s)
	for i := range 2 {
		r.request(uint8(i), write(ga, 1))
		if r.confirmed(nil) {
			t.Fatalf("telegram %d confirmed", i)
		}
		if e := ev.wait(t, server.EventTelegramRefused); !errors.Is(e.Err, server.ErrDecisionFailed) {
			t.Fatalf("event %+v", e)
		}
	}
	noFrame(t, other)
	r.request(2, write(ga, 3))
	if !r.confirmed(nil) {
		t.Fatal("the telegram after the failures was refused")
	}
	if f := receive(t, other); lastOctet(f) != 3 {
		t.Fatalf("delivered %v", f)
	}
}

// TestTelegramAuthorizerLateAfterConnectionEnd: a decision that blocks
// until its connection ends (CloseConnection) and then allows refuses:
// the telegram is not distributed.
func TestTelegramAuthorizerLateAfterConnectionEnd(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	entered := make(chan server.TelegramRequest, 1)
	s, _ := start(t, server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(ctx context.Context, req server.TelegramRequest) error {
		entered <- req
		<-ctx.Done()
		return nil
	}))
	var taps atomic.Int32
	s.Subscribe(func(server.Telegram) { taps.Add(1) })
	r := dialRaw(t, s)
	r.request(0, write(ga, 1))
	req := recv(t, entered, "the decision")
	if err := s.CloseConnection(req.Conn); err != nil {
		t.Fatal(err)
	}
	if e := ev.wait(t, server.EventTelegramRefused); !errors.Is(e.Err, server.ErrDecisionEnded) || e.Conn != req.Conn {
		t.Fatalf("event %+v", e)
	}
	if n := taps.Load(); n != 0 {
		t.Fatalf("Subscribe saw %d telegrams", n)
	}
}

// TestTelegramAuthorizerLateAfterClose: a decision that blocks until the
// server closes and then allows refuses.
func TestTelegramAuthorizerLateAfterClose(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	entered := make(chan struct{})
	s, _ := start(t, server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(ctx context.Context, _ server.TelegramRequest) error {
		close(entered)
		<-ctx.Done()
		return nil
	}))
	var taps atomic.Int32
	s.Subscribe(func(server.Telegram) { taps.Add(1) })
	r := dialRaw(t, s)
	r.request(0, write(ga, 1))
	recv(t, entered, "the decision")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if e := ev.wait(t, server.EventTelegramRefused); !errors.Is(e.Err, server.ErrDecisionEnded) {
		t.Fatalf("event %+v", e)
	}
	if n := taps.Load(); n != 0 {
		t.Fatalf("Subscribe saw %d telegrams", n)
	}
}

// TestTelegramAuthorizerBlockingHolds: while a decision blocks, the
// telegram has no effect and the connection keeps its channel; the
// decision gets a context of the connection's with a deadline, which
// nothing cancels before it or the end of the connection.
func TestTelegramAuthorizerBlockingHolds(t *testing.T) {
	leak.Check(t)
	server.SetTelegramDecisionTimeout(t, time.Hour)
	release := make(chan struct{})
	entered := make(chan context.Context, 1)
	s, _ := start(t, server.WithTelegramAuthorizer(func(ctx context.Context, _ server.TelegramRequest) error {
		entered <- ctx
		<-release
		return nil
	}))
	var taps atomic.Int32
	s.Subscribe(func(server.Telegram) { taps.Add(1) })
	r := dialRaw(t, s)
	r.request(0, write(ga, 1))
	dctx := recv(t, entered, "the decision")
	time.Sleep(50 * time.Millisecond)
	if n := taps.Load(); n != 0 || dctx.Err() != nil {
		t.Fatalf("while blocked: %d telegrams, context %v", n, dctx.Err())
	}
	if _, ok := dctx.Deadline(); !ok {
		t.Fatal("the decision has no deadline")
	}
	if conns := s.Connections(); len(conns) != 1 || conns[0].Channel != r.ch {
		t.Fatalf("connections %+v", conns)
	}
	close(release)
	if !r.confirmed(nil) {
		t.Fatal("refused after release")
	}
	eventually(t, "the telegram", func() bool { return taps.Load() == 1 })
}

// TestSecureSourceRefusedEvent: a secure tunnel's telegram with a foreign
// source is an EventTelegramRefused with ErrForeignSource; authentication
// results are events.
func TestSecureEvents(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	dev, _ := secure.DeviceAuthenticationCode("dev")
	u, _ := secure.UserPasswordKey("pw")
	s, err := server.New(server.WithListenAddr("127.0.0.1:0"), server.WithDiscovery(false),
		server.WithTunnelAddresses(knx.MustParseIndividualAddress("1.1.10")), server.WithEvents(ev.hook),
		server.WithSecure(dev, map[uint8]server.SecureUser{2: {Key: u}}))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	r := dialSecure(t, s.Addr().String())
	r.open()
	if st := r.authenticate(3, "pw"); st != knxnetip.SessionAuthFailed {
		t.Fatalf("status %v", st)
	}
	e := ev.wait(t, server.EventAuthenticationFailed)
	if e.User != 3 || e.Secure || e.Session != r.resp.SessionID || !e.TCP {
		t.Fatalf("event %+v", e)
	}
	if st := r.authenticate(2, "pw"); st != knxnetip.SessionAuthSuccess {
		t.Fatalf("status %v", st)
	}
	if e := ev.wait(t, server.EventAuthenticated); e.User != 2 || !e.Secure || e.Session != r.resp.SessionID {
		t.Fatalf("event %+v", e)
	}
	r.writeWrapped(connectReq())
	resp, ok := r.mustRead().(*knxnetip.ConnectResponse)
	if !ok || resp.Status != knxnetip.StatusNoError {
		t.Fatalf("connect %+v", resp)
	}
	if e := ev.wait(t, server.EventConnected); !e.Secure || e.User != 2 || e.Session != r.resp.SessionID {
		t.Fatalf("event %+v", e)
	}
	b, _ := cemi.Marshal(cemi.NewGroupFrame(cemi.LDataReq, knx.MustParseIndividualAddress("1.1.99"), ga, knx.PriorityLow, []byte{0x00, 0x81}))
	r.writeWrapped(&knxnetip.TunnellingRequest{Channel: resp.Channel, CEMI: b})
	if e := ev.wait(t, server.EventTelegramRefused); !errors.Is(e.Err, server.ErrForeignSource) || e.User != 2 {
		t.Fatalf("event %+v", e)
	}
	r.c.Close()
	if e := ev.wait(t, server.EventDisconnected); e.Reason != server.ReasonTransportClosed {
		t.Fatalf("event %+v", e)
	}
	if e := ev.wait(t, server.EventSessionEnded); e.Session != r.resp.SessionID || e.Err == nil || e.User != 2 {
		t.Fatalf("event %+v", e)
	}
}

// TestCloseConnection ends a connection by its identifier: the client gets
// DISCONNECT_REQUEST, the end is reported, and a second call, or one with
// an unknown identifier, matches knx.ErrClosed.
func TestCloseConnection(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	s, m := start(t, server.WithEvents(ev.hook))
	r := dialRaw(t, s)
	e := ev.wait(t, server.EventConnected)
	if err := s.CloseConnection(e.Conn); err != nil {
		t.Fatal(err)
	}
	if req, _ := fakeknx.Expect[*knxnetip.DisconnectRequest](r.p, wait); req.Channel != r.ch {
		t.Fatalf("DISCONNECT_REQUEST %+v", req)
	}
	if d := ev.wait(t, server.EventDisconnected); d.Conn != e.Conn || d.Reason != server.ReasonCloseConnection || d.Err != nil {
		t.Fatalf("event %+v", d)
	}
	// The metrics are called on the reporter, apart from the events: wait for them.
	eventually(t, "OnDisconnect", func() bool { return m.get(func(m *metrics) int { return len(m.disconnects) }) == 1 })
	for _, id := range []uint64{e.Conn, 0, 12345} {
		if err := s.CloseConnection(id); !errors.Is(err, knx.ErrClosed) {
			t.Errorf("CloseConnection(%d) = %v, want knx.ErrClosed", id, err)
		}
	}
	if n := len(s.Connections()); n != 0 {
		t.Fatalf("%d connections", n)
	}
}

// TestReconnectReported: a CONNECT_REQUEST from the endpoints of an open
// connection ends it and opens a new one on the same channel: both are
// reported, the new one with an identifier of its own.
func TestReconnectReported(t *testing.T) {
	ev := newEvents()
	m := &connectCounter{}
	s, _ := start(t, server.WithEvents(ev.hook), server.WithMetrics(m))
	r := newRaw(t, s)
	r.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer))
	first := ev.wait(t, server.EventConnected)
	ch := r.ch
	r.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer))
	gone := ev.wait(t, server.EventDisconnected)
	second := ev.wait(t, server.EventConnected)
	if r.ch != ch || gone.Conn != first.Conn || gone.Reason != server.ReasonReplaced || gone.Err == nil ||
		second.Conn == first.Conn || second.Channel != ch {
		t.Fatalf("first %+v, gone %+v, second %+v", first, gone, second)
	}
	// The metrics are called on the reporter, apart from the events: wait
	// for them.
	eventually(t, "OnConnect 2 and OnDisconnect 1", func() bool { return m.connects.Load() == 2 && m.disconnects.Load() == 1 })
	if conns := s.Connections(); len(conns) != 1 || conns[0].ID != second.Conn {
		t.Fatalf("connections %+v", conns)
	}
}

type connectCounter struct {
	knx.NopMetrics
	connects, disconnects atomic.Int32
}

func (m *connectCounter) OnConnect(_ netAddr, _ uint8)             { m.connects.Add(1) }
func (m *connectCounter) OnDisconnect(_ netAddr, _ uint8, _ error) { m.disconnects.Add(1) }

// TestCallbacksThatEndTheirGoroutine: a Subscribe callback, a device's
// change handler, an event hook and a metrics method that call
// runtime.Goexit or panic do not stop the server: it reads on, answers
// descriptions and keeps its connections.
func TestCallbacksThatEndTheirGoroutine(t *testing.T) {
	leak.Check(t)
	var once sync.Once
	s, _ := start(t, server.WithEvents(func(e server.Event) {
		if e.Kind == server.EventConnected {
			runtime.Goexit()
		}
	}), server.WithMetrics(panicMetrics{}))
	s.Subscribe(func(server.Telegram) { once.Do(runtime.Goexit) })
	s.Subscribe(func(server.Telegram) { panic("tap") })
	d := device.New("actuator", knx.MustParseIndividualAddress("1.1.1"))
	obj, _ := device.NewGroupObject("switch", "1.001", "CRWTU", ga.String())
	d.Add(obj)
	d.OnChange(func(device.Event) { runtime.Goexit() })
	s.AddDevice(d)
	other := dialTunnel(t, s)
	r := dialRaw(t, s)
	for i := range 3 {
		r.request(uint8(i), write(ga, byte(i)))
		if !r.confirmed(nil) {
			t.Fatalf("telegram %d refused", i)
		}
		if f := receive(t, other); lastOctet(f) != byte(i) {
			t.Fatalf("delivered %v", f)
		}
	}
	if friendlyName(t, s) == "" {
		t.Fatal("no description")
	}
	if n := len(s.Connections()); n != 2 {
		t.Fatalf("%d connections", n)
	}
}

// panicMetrics panics in every per-frame method.
type panicMetrics struct{ knx.NopMetrics }

func (panicMetrics) OnFrameReceived(netAddr, uint16, int) { panic("metrics") }
func (panicMetrics) OnFrameSent(netAddr, uint16, int)     { panic("metrics") }
func (panicMetrics) OnConnect(netAddr, uint8)             { panic("metrics") }

// TestTelegramAuthorizerRouting: a routing indication is decided too; a
// refused one reaches no client, tap or device, an allowed one does.
func TestTelegramAuthorizerRouting(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	reqs := make(chan server.TelegramRequest, 4)
	s, _, _, local := startRouter(t, server.WithEvents(ev.hook), server.WithTelegramAuthorizer(func(_ context.Context, req server.TelegramRequest) error {
		reqs <- req
		if lastOctet(req.Frame) == 1 {
			return errors.New("refused")
		}
		return nil
	}))
	c := dialTunnel(t, s)
	p := fakeknx.Listen(t)
	p.Send(local, &knxnetip.RoutingIndication{CEMI: indication(1, 6)})
	req := recv(t, reqs, "the decision")
	if req.Origin != server.FromRouting || req.Conn != 0 || req.Channel != 0 || req.Secure || req.Remote != p.Addr() {
		t.Fatalf("request %+v", req)
	}
	if e := ev.wait(t, server.EventTelegramRefused); e.Origin != server.FromRouting || e.Conn != 0 {
		t.Fatalf("event %+v", e)
	}
	p.Send(local, &knxnetip.RoutingIndication{CEMI: indication(2, 6)})
	if f := receive(t, c); lastOctet(f) != 2 {
		t.Fatalf("got %v, want the allowed telegram only", f)
	}
	ev.wait(t, server.EventTelegramAllowed)
}

func TestKindsAndReasonsHaveNames(t *testing.T) {
	names := map[string]bool{}
	for k := server.EventConnected; k <= server.EventTelegramRefused; k++ {
		names[k.String()] = true
	}
	for r := server.ReasonClientDisconnect; r <= server.ReasonReplaced; r++ {
		names[r.String()] = true
	}
	for k := server.KindTunnel; k <= server.KindDeviceManagement; k++ {
		names[k.String()] = true
	}
	if len(names) != 10+7+3 {
		t.Fatalf("%d distinct names: %v", len(names), names)
	}
	for _, s := range []string{server.EventKind(0).String(), server.Reason(0).String(), server.ConnectionKind(9).String()} {
		if names[s] || s == "" {
			t.Errorf("unknown value named %q", s)
		}
	}
}

// TestConnectAuthorizerSecureSession: a connect in a secure session over
// UDP is decided with the session's user, and opens when allowed.
func TestConnectAuthorizerSecureSession(t *testing.T) {
	leak.Check(t)
	reqs := make(chan server.ConnectRequest, 2)
	s, _ := start(t, secureOptions(), server.WithConnectAuthorizer(func(_ context.Context, r server.ConnectRequest) error {
		reqs <- r
		return nil
	}))
	cred, _ := secure.NewCredentials(2, "pw2", "dev")
	c := dialTunnel(t, s, tunnel.WithSecure(cred), tunnel.WithUDP())
	r := recv(t, reqs, "the decision")
	if r.TCP || !r.Secure || r.User != 2 || r.Session == 0 || r.Kind != server.KindTunnel {
		t.Fatalf("request %+v", r)
	}
	if c.IndividualAddress() != slot2 {
		t.Fatalf("tunnel address %s", c.IndividualAddress())
	}
}

// TestTelegramAuthorizerSecureRouting: an indication that arrived in a
// secure routing wrapper is decided as secured.
func TestTelegramAuthorizerSecureRouting(t *testing.T) {
	key := secure.Key{1, 2, 3}
	reqs := make(chan server.TelegramRequest, 4)
	s, _, _, local := startRouter(t, server.WithSecureRouting(key, 100*time.Millisecond), server.WithTelegramAuthorizer(func(_ context.Context, req server.TelegramRequest) error {
		reqs <- req
		return nil
	}))
	c := dialTunnel(t, s)
	recv(t, s.TimerSynchronized(), "the end of the timer synchronisation")
	p := fakeknx.Listen(t)
	plain, _ := knxnetip.Marshal(&knxnetip.RoutingIndication{CEMI: indication(5, 6)})
	w, _ := secure.Seal(key, 0, 1<<40, [6]byte{0, 0xfa, 1}, 1, plain)
	p.Send(local, w)
	for {
		req := recv(t, reqs, "the decision")
		if req.Origin != server.FromRouting {
			continue // the tunnel's own telegrams, if any
		}
		if !req.Secure || lastOctet(req.Frame) != 5 {
			t.Fatalf("request %+v", req)
		}
		break
	}
	if f := receive(t, c); lastOctet(f) != 5 {
		t.Fatalf("secured indication: %v", f)
	}
}

// TestSessionEndedCauseTCP: a secure session over TCP that has not
// authenticated, replaced by a new connection at the limit, is reported
// as ended with the replacement as its cause.
func TestSessionEndedCauseTCP(t *testing.T) {
	warmKeys()
	ev := newEvents()
	s, _ := start(t, secureOptions(), server.WithEvents(ev.hook))
	for range 6 {
		r := dialTCPRaw(t, s)
		kp, _ := secure.NewKeyPair()
		r.sendMsg(&knxnetip.SessionRequest{Control: knxnetip.TCPHPAI(), PublicKey: kp.Public})
		if _, err := r.next(); err != nil {
			t.Fatal(err)
		}
	}
	if err := secureDial(t, s, false); err != nil {
		t.Fatalf("secure TCP dial with the connections taken: %v", err)
	}
	for {
		e := ev.wait(t, server.EventSessionEnded)
		if !e.TCP || e.Session == 0 || e.Err == nil {
			t.Fatalf("event %+v", e)
		}
		if strings.Contains(e.Err.Error(), "replaced") {
			break
		}
	}
}
