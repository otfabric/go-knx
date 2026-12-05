// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/device"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/server"
	"github.com/otfabric/go-knx/tunnel"
)

// returnsWithin runs f and reports whether it returned within d.
func returnsWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// C1: the janitor runs no application code. The repetition of an answer
// of the server's device that was not acknowledged reaches the taps on
// the server's own lane; while a tap blocks on it, a connection without
// heartbeat is still ended.
func TestJanitorRunsNoApplicationCode(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 3 s acknowledgement timeout")
	}
	t.Run("control", func(t *testing.T) { janitorRepetition(t, false) })
	t.Run("blocking tap", func(t *testing.T) { janitorRepetition(t, true) })
}

func janitorRepetition(t *testing.T, block bool) {
	s, _ := start(t, server.WithConnectionAliveTime(time.Second))
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	dev := knx.MustParseIndividualAddress("15.15.0")
	var armed atomic.Bool
	entered := make(chan struct{}, 1)
	defer s.Subscribe(func(tg server.Telegram) {
		if armed.Load() && tg.Origin == server.FromServer && tg.Frame.Source == dev {
			select {
			case entered <- struct{}{}:
			default:
			}
			if block {
				<-release
			}
		}
	})()
	r := dialRaw(t, s)
	seq := uint8(0)
	send := func(tpdu []byte) {
		t.Helper()
		r.request(seq, cemi.NewIndividualFrame(cemi.LDataReq, 0, dev, knx.PrioritySystem, tpdu))
		if a, _ := fakeknx.Expect[*knxnetip.TunnellingAck](r.p, wait); a.Seq != seq {
			t.Fatalf("ack %+v, want %d", a, seq)
		}
		seq++
	}
	send(apdu.TPDU{TPCI: apdu.TPCI{Kind: apdu.TConnect}}.Bytes())
	r.nextFrame() // L_Data.con
	send(apdu.TPDU{TPCI: apdu.TPCI{Kind: apdu.TDataConnected, Seq: 0}, APCI: apdu.DeviceDescriptorReadService}.Bytes())
	r.nextFrame() // T_Ack
	r.nextFrame() // the answer, not acknowledged
	armed.Store(true)
	select {
	case <-entered:
	case <-time.After(8 * time.Second):
		t.Fatal("no repetition reached the tap")
	}
	// b connects and never sends a heartbeat: with an alive time of 1 s
	// the server ends it.
	b := dialRaw(t, s)
	deadline := time.Now().Add(4 * time.Second)
	for {
		x, ok := b.p.Next(time.Until(deadline))
		if !ok {
			t.Fatal("a connection without heartbeat was not ended while a tap blocks")
		}
		if _, ok := x.Msg.(*knxnetip.DisconnectRequest); ok {
			return
		}
	}
}

// C4: Close called from the event hook returns: it stops waiting for the
// hook that called it after report.StopWait.
func TestCloseFromEventHook(t *testing.T) {
	var srv atomic.Pointer[server.Server]
	closed := make(chan struct{})
	var once sync.Once
	s, _ := start(t, server.WithEvents(func(e server.Event) {
		if e.Kind == server.EventConnected {
			once.Do(func() { srv.Load().Close(); close(closed) })
		}
	}))
	srv.Store(s)
	newRaw(t, s).connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer))
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close called from the event hook did not return")
	}
}

// C4: Close called from a tap returns.
func TestCloseFromTap(t *testing.T) {
	s, _ := start(t)
	closed := make(chan struct{})
	var once sync.Once
	defer s.Subscribe(func(server.Telegram) {
		once.Do(func() { s.Close(); close(closed) })
	})()
	c := dialLaneClient(t, s)
	c.send(0, 1)
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close called from a tap did not return")
	}
}

// C11: Close does not wait for a TelegramAuthorizer that does not return
// (it ignores its context): the call is abandoned and counted.
func TestCloseAbandonsTelegramAuthorizer(t *testing.T) {
	server.SetTelegramDecisionTimeout(t, time.Hour)
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	s, _ := start(t, server.WithTelegramAuthorizer(func(context.Context, server.TelegramRequest) error {
		entered <- struct{}{}
		<-release
		return nil
	}))
	t.Cleanup(func() { close(release) })
	c := dialLaneClient(t, s)
	c.send(0, 1)
	recv(t, entered, "the decision")
	if !returnsWithin(3*time.Second, func() { s.Close() }) {
		t.Fatal("Close did not return while a TelegramAuthorizer blocks")
	}
	abandoned(t, s)
}

// C11: the same for a ConnectAuthorizer over UDP.
func TestCloseAbandonsConnectAuthorizer(t *testing.T) {
	server.SetConnectDecisionTimeout(t, time.Hour)
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	s, _ := start(t, server.WithConnectAuthorizer(func(context.Context, server.ConnectRequest) error {
		entered <- struct{}{}
		<-release
		return nil
	}))
	t.Cleanup(func() { close(release) })
	r := newRaw(t, s)
	r.p.Send(r.srv, &knxnetip.ConnectRequest{Control: r.p.HPAI(), Data: r.p.HPAI(), CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)})
	recv(t, entered, "the decision")
	if !returnsWithin(3*time.Second, func() { s.Close() }) {
		t.Fatal("Close did not return while a ConnectAuthorizer blocks")
	}
	abandoned(t, s)
}

// abandoned checks that Close counted one abandoned call.
func abandoned(t *testing.T, s *server.Server) {
	t.Helper()
	if n := settled(func() int { return s.Stats().Abandoned }); n != 1 {
		t.Errorf("Stats().Abandoned = %d after Close, want 1", n)
	}
}

// slowLogger blocks in Debugf while armed, until released.
type slowLogger struct {
	knx.Logger
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (l *slowLogger) Debugf(string, ...any) {
	if l.armed.Load() {
		select {
		case l.entered <- struct{}{}:
		default:
		}
		<-l.release
	}
}

// C8: the events have a queue of their own. Log entries that fill the
// logger's queue while the logger is slow do not take the place of an
// event after them.
func TestEventsQueueApartFromLogEntries(t *testing.T) {
	t.Run("few log entries", func(t *testing.T) { eventAfterLogEntries(t, false) })
	t.Run("full log queue", func(t *testing.T) { eventAfterLogEntries(t, true) })
}

func eventAfterLogEntries(t *testing.T, full bool) {
	l := &slowLogger{Logger: knx.NopLogger(), entered: make(chan struct{}, 1), release: make(chan struct{})}
	ev := newEvents()
	s, _ := start(t, server.WithLogger(l), server.WithEvents(ev.hook))
	released := false
	t.Cleanup(func() {
		if !released {
			close(l.release)
		}
	})
	p := fakeknx.Listen(t)
	l.armed.Store(true)
	p.SendRaw(addrOf(s), []byte{1, 2, 3})
	recv(t, l.entered, "the logger")
	if full {
		fillReporter(t, s, p)
	}
	// A CONNECT_REQUEST with TCP HPAIs over UDP is refused: the answer
	// comes after the datagrams before it were read.
	tcp := knxnetip.TCPHPAI()
	p.Send(addrOf(s), &knxnetip.ConnectRequest{Control: tcp, Data: tcp, CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)})
	if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](p, wait); resp.Status == knxnetip.StatusNoError {
		t.Fatal("connect not refused")
	}
	l.armed.Store(false)
	close(l.release)
	released = true
	deadline := time.Now().Add(wait)
	for ev.count(server.EventConnectRefused) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the connect refusal's event was dropped behind log entries")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fillReporter sends undecodable datagrams until the reporter, its
// logger blocked, drops calls. It sends them in batches, each followed by
// a DESCRIPTION_REQUEST whose answer says the server read the batch: the
// datagrams never pile up in the socket's receive buffer, where the
// kernel would drop the ones after them.
func fillReporter(t *testing.T, s *server.Server, p *fakeknx.Peer) {
	t.Helper()
	const batch, most = 64, 64
	for range most {
		for range batch {
			p.SendRaw(addrOf(s), []byte{1, 2, 3})
		}
		p.Send(addrOf(s), &knxnetip.DescriptionRequest{Control: p.HPAI()})
		fakeknx.Expect[*knxnetip.DescriptionResponse](p, wait)
		if s.Stats().ReportsDropped > 0 {
			return
		}
	}
	t.Fatalf("the reporter dropped nothing after %d datagrams", batch*most)
}

// tmetrics blocks (or calls Goexit) in OnDecodeError while armed.
type tmetrics struct {
	knx.NopMetrics
	armed   atomic.Bool
	goexit  bool
	entered chan struct{}
	release chan struct{}
}

func (m *tmetrics) OnDecodeError(net.Addr, error) {
	if !m.armed.Load() {
		return
	}
	select {
	case m.entered <- struct{}{}:
	default:
	}
	if m.goexit {
		m.armed.Store(false)
		runtime.Goexit()
	}
	<-m.release
}

// localOf returns the loopback endpoint of the tunnel client's socket.
func localOf(t *testing.T, c *tunnel.Conn) netip.AddrPort {
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("local address %v", c.LocalAddr())
	}
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(a.Port))
}

// C1: the tunnel's reader runs no application code: while a metrics
// method blocks, the server's telegrams are acknowledged and delivered.
func TestTunnelReaderRunsNoMetrics(t *testing.T) {
	s, _ := start(t)
	m := &tmetrics{entered: make(chan struct{}, 1), release: make(chan struct{})}
	c := dialTunnel(t, s, tunnel.WithMetrics(m))
	t.Cleanup(func() { close(m.release) })
	m.armed.Store(true)
	fakeknx.Listen(t).SendRaw(localOf(t, c), []byte{1, 2, 3})
	recv(t, m.entered, "the metrics")
	if err := s.Send(write(ga, 7)); err != nil {
		t.Fatal(err)
	}
	cx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	if _, err := c.Receive(cx); err != nil {
		t.Fatalf("the server's telegram was not delivered while a metrics method blocks: %v", err)
	}
}

// C6: a metrics method that calls runtime.Goexit does not end the
// tunnel's reader.
func TestTunnelReaderSurvivesGoexit(t *testing.T) {
	s, _ := start(t)
	m := &tmetrics{goexit: true, entered: make(chan struct{}, 1), release: make(chan struct{})}
	c := dialTunnel(t, s, tunnel.WithMetrics(m))
	m.armed.Store(true)
	fakeknx.Listen(t).SendRaw(localOf(t, c), []byte{1, 2, 3})
	recv(t, m.entered, "the metrics")
	if err := s.Send(write(ga, 7)); err != nil {
		t.Fatal(err)
	}
	cx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	if _, err := c.Receive(cx); err != nil {
		t.Fatalf("the server's telegram was not delivered after a metrics method called Goexit: %v (state %s)", err, c.State())
	}
}

// C11: Close does not wait for a device's OnChange handler that does not
// return: it is abandoned and counted, and the device's answers after it
// are not distributed.
func TestCloseAbandonsDeviceHandler(t *testing.T) {
	s, _ := start(t)
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	t.Cleanup(func() { close(release) })
	d := device.New("actuator", knx.MustParseIndividualAddress("1.1.1"))
	// A one-octet type: the telegrams of laneClient carry one octet.
	obj, err := device.NewGroupObject("counter", "5.010", "CW", ga.String())
	if err != nil {
		t.Fatal(err)
	}
	d.Add(obj)
	d.OnChange(func(device.Event) {
		entered <- struct{}{}
		<-release
	})
	s.AddDevice(d)
	c := dialLaneClient(t, s)
	c.send(0, 1)
	recv(t, entered, "the device's handler")
	if !returnsWithin(3*time.Second, func() { s.Close() }) {
		t.Fatal("Close did not return while a device's handler blocks")
	}
	abandoned(t, s)
}

// settled returns abandoned() once it is 1, or its last value after a
// while. Stats().Abandoned counts the abandoned calls that have not
// returned yet. Right after a Close that waited its whole second, the
// reporter may still be in a call that Close abandoned as well, counted
// until it returns; the call the test blocks stays abandoned.
func settled(abandoned func() int) int {
	deadline := time.Now().Add(2 * time.Second)
	n := abandoned()
	for n != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		n = abandoned()
	}
	return n
}
