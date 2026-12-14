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
	"github.com/otfabric/go-knx/internal/leak"
	"github.com/otfabric/go-knx/internal/report"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/server"
	"github.com/otfabric/go-knx/tunnel"
)

// closeTook runs Close and returns how long it took.
func closeTook(close func()) time.Duration {
	start := time.Now()
	close()
	return time.Since(start)
}

// prompt fails unless d is well within report.StopWait.
func prompt(t *testing.T, d time.Duration) {
	t.Helper()
	if d >= report.StopWait/2 {
		t.Errorf("Close from the callback took %v, want well under %v", d, report.StopWait)
	}
}

// bounded fails unless d is report.StopWait or a little more: Close
// waited for the blocked callback, and no longer.
func bounded(t *testing.T, d time.Duration) {
	t.Helper()
	if d < report.StopWait-50*time.Millisecond || d > 3*time.Second {
		t.Errorf("Close took %v, want about %v", d, report.StopWait)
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

// C4: Close called from the event hook does not wait for the hook: it
// returns well within report.StopWait.
func TestCloseFromEventHook(t *testing.T) {
	var srv atomic.Pointer[server.Server]
	took := make(chan time.Duration, 1)
	var once sync.Once
	s, _ := start(t, server.WithEvents(func(e server.Event) {
		if e.Kind == server.EventConnected {
			once.Do(func() { took <- closeTook(func() { _ = srv.Load().Close() }) })
		}
	}))
	srv.Store(s)
	newRaw(t, s).connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer))
	prompt(t, recv(t, took, "Close from the event hook to return"))
}

// C4: Close called from a tap does not wait for the tap: it returns well
// within report.StopWait.
func TestCloseFromTap(t *testing.T) {
	s, _ := start(t)
	took := make(chan time.Duration, 1)
	var once sync.Once
	defer s.Subscribe(func(server.Telegram) {
		once.Do(func() { took <- closeTook(func() { _ = s.Close() }) })
	})()
	c := dialLaneClient(t, s)
	c.send(0, 1)
	prompt(t, recv(t, took, "Close from a tap to return"))
}

// C4, indirect: Close from a goroutine that a tap started and waits for is
// not recognised as the tap's own call. That miss falls back to the
// bounded wait: Close returns after report.StopWait, having abandoned the
// tap, counted.
func TestCloseFromGoroutineOfTap(t *testing.T) {
	s, _ := start(t)
	took := make(chan time.Duration, 1)
	abandoned := make(chan int, 1)
	var once sync.Once
	defer s.Subscribe(func(server.Telegram) {
		once.Do(func() {
			done := make(chan struct{})
			start := time.Now()
			go func() {
				_ = s.Close()
				abandoned <- settled(func() int { return s.Stats().Abandoned })
				close(done)
			}()
			<-done
			took <- time.Since(start)
		})
	})()
	c := dialLaneClient(t, s)
	c.send(0, 1)
	bounded(t, recv(t, took, "Close to return"))
	if n := <-abandoned; n != 1 {
		t.Errorf("Stats().Abandoned = %d after Close, want 1", n)
	}
}

// C11: Close from another goroutine waits for a tap that blocks, at most
// report.StopWait.
func TestCloseWaitsForTap(t *testing.T) {
	s, _ := start(t)
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	defer s.Subscribe(func(server.Telegram) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})()
	c := dialLaneClient(t, s)
	c.send(0, 1)
	recv(t, entered, "the tap")
	bounded(t, closeTook(func() { _ = s.Close() }))
	abandoned(t, s)
	// The gauge falls once the tap returned; the total stays. (It is 2 if
	// Close abandoned the reporter in a call as well.)
	total := s.Stats().AbandonedTotal
	if total < 1 {
		t.Errorf("Stats().AbandonedTotal = %d, want at least 1", total)
	}
	unblock()
	eventually(t, "the abandoned tap to return", func() bool { return s.Stats().Abandoned == 0 })
	if n := s.Stats().AbandonedTotal; n != total {
		t.Errorf("Stats().AbandonedTotal = %d after the tap returned, want %d still", n, total)
	}
}

// lateMetrics counts the calls made after closed is set.
type lateMetrics struct {
	closed *atomic.Bool
	late   *atomic.Int32
}

func (m lateMetrics) count() {
	if m.closed.Load() {
		m.late.Add(1)
	}
}

func (m lateMetrics) OnConnect(net.Addr, uint8)             { m.count() }
func (m lateMetrics) OnDisconnect(net.Addr, uint8, error)   { m.count() }
func (m lateMetrics) OnFrameSent(net.Addr, uint16, int)     { m.count() }
func (m lateMetrics) OnFrameReceived(net.Addr, uint16, int) { m.count() }
func (m lateMetrics) OnDecodeError(net.Addr, error)         { m.count() }
func (m lateMetrics) OnRetransmit(net.Addr, uint8)          { m.count() }
func (m lateMetrics) OnDropped(net.Addr, string)            { m.count() }

// C4, C11: Close of one server called from a tap of another does not
// wait for the first server's tap in progress either: it returns
// promptly, the tap it did not wait for is counted as abandoned until it
// returns, and nothing of that server is called after Close.
func TestCloseFromAnotherServersTap(t *testing.T) {
	var closed atomic.Bool
	var late atomic.Int32
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	b, _ := start(t, server.WithMetrics(lateMetrics{&closed, &late}), server.WithEvents(func(server.Event) {
		if closed.Load() {
			late.Add(1)
		}
	}))
	defer b.Subscribe(func(server.Telegram) {
		if closed.Load() {
			late.Add(1)
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})()
	a, _ := start(t)
	took := make(chan time.Duration, 1)
	var once sync.Once
	defer a.Subscribe(func(server.Telegram) {
		once.Do(func() {
			d := closeTook(func() { _ = b.Close() })
			closed.Store(true)
			took <- d
		})
	})()
	cb := dialLaneClient(t, b)
	cb.send(0, 1)
	recv(t, entered, "the tap of the server closed")
	ca := dialLaneClient(t, a)
	ca.send(0, 1)
	prompt(t, recv(t, took, "Close from the other server's tap to return"))
	abandoned(t, b)
	close(release)
	eventually(t, "the abandoned tap to return", func() bool { return b.Stats().Abandoned == 0 })
	if n := b.Stats().AbandonedTotal; n != 1 {
		t.Errorf("Stats().AbandonedTotal = %d after the tap returned, want 1 still", n)
	}
	time.Sleep(50 * time.Millisecond)
	if n := late.Load(); n != 0 {
		t.Fatalf("%d calls of the closed server's application code after Close", n)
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
	bounded(t, closeTook(func() { _ = s.Close() }))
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
	bounded(t, closeTook(func() { _ = s.Close() }))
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
	bounded(t, closeTook(func() { _ = s.Close() }))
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

// recvMetrics blocks OnFrameReceived, an ordinary metric, while armed,
// and counts OnConnect, a security one.
type recvMetrics struct {
	knx.NopMetrics
	armed    atomic.Bool
	entered  chan struct{}
	release  chan struct{}
	connects atomic.Int32
}

func (m *recvMetrics) OnFrameReceived(net.Addr, uint16, int) {
	if !m.armed.Load() {
		return
	}
	select {
	case m.entered <- struct{}{}:
	default:
	}
	<-m.release
}

func (m *recvMetrics) OnConnect(net.Addr, uint8) { m.connects.Add(1) }

// OBS-R03: the metrics of ordinary traffic do not take the capacity of
// those of security-relevant facts. With OnFrameReceived blocked and
// the ordinary queue overflowing, a tunnel's connection is still reported
// to OnConnect, and only ReportsDropped moves.
func TestSecurityMetricsApartFromOrdinary(t *testing.T) {
	leak.Check(t)
	m := &recvMetrics{entered: make(chan struct{}, 1), release: make(chan struct{})}
	s, _ := start(t, server.WithMetrics(m))
	released := false
	t.Cleanup(func() {
		if !released {
			close(m.release)
		}
	})
	p := fakeknx.Listen(t)
	m.armed.Store(true)
	p.Send(addrOf(s), &knxnetip.DescriptionRequest{Control: p.HPAI()})
	fakeknx.Expect[*knxnetip.DescriptionResponse](p, wait)
	recv(t, m.entered, "OnFrameReceived")
	// Each description request queues an OnFrameReceived and an
	// OnFrameSent behind the blocked one; the answer says it was read.
	for i := 0; s.Stats().ReportsDropped == 0; i++ {
		if i == report.Queue {
			t.Fatalf("no ordinary report dropped after %d requests", i)
		}
		p.Send(addrOf(s), &knxnetip.DescriptionRequest{Control: p.HPAI()})
		fakeknx.Expect[*knxnetip.DescriptionResponse](p, wait)
	}
	dialTunnel(t, s)
	deadline := time.Now().Add(wait)
	for m.connects.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("OnConnect waited behind the blocked ordinary metrics")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := s.Stats(); st.SecurityReportsDropped != 0 || st.ReportsDropped == 0 {
		t.Fatalf("stats %+v", st)
	}
	m.armed.Store(false)
	close(m.release)
	released = true
}
