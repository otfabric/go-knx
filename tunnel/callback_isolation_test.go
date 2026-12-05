// SPDX-License-Identifier: MIT

package tunnel_test

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/internal/report"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/tunnel"
)

type retransmitMetrics struct {
	knx.NopMetrics
	entered chan struct{}
	release chan struct{}
}

func (m *retransmitMetrics) OnRetransmit(net.Addr, uint8) {
	select {
	case m.entered <- struct{}{}:
	default:
	}
	<-m.release
}

// C1: no application code runs inside the send turn. A TUNNELLING_REQUEST
// that is not acknowledged is retransmitted while the metrics method
// reporting the retransmission blocks.
func TestRetransmitOffTheMetrics(t *testing.T) {
	t.Run("metrics return", func(t *testing.T) { retransmit(t, false) })
	t.Run("metrics block", func(t *testing.T) { retransmit(t, true) })
}

func retransmit(t *testing.T, block bool) {
	m := &retransmitMetrics{entered: make(chan struct{}, 1), release: make(chan struct{})}
	f := dial(t, tunnel.WithMetrics(m))
	if block {
		t.Cleanup(func() { close(m.release) })
	} else {
		close(m.release)
	}
	res := f.send(groupWrite(1))
	first := f.expectRequest() // not acknowledged
	select {
	case <-m.entered:
	case <-time.After(wait):
		t.Fatal("no retransmission reported")
	}
	again := f.expectRequest()
	if again.Seq != first.Seq {
		t.Fatalf("sequence %d, want %d", again.Seq, first.Seq)
	}
	f.ack(again.Seq, knxnetip.StatusNoError)
	f.confirm(again, 0, false)
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

// lose makes the fake server disconnect the client's channel.
func (f *fixture) lose() {
	ctrl := f.connReq.Control.Addr
	if f.connReq.Control.IsRouteBack() {
		ctrl = f.client
	}
	f.p.Send(ctrl, &knxnetip.DisconnectRequest{Channel: f.ch, Control: f.p.HPAI()})
}

// C11: Close does not wait for a state handler that does not return
// (here for StateReconnecting, after the server ended the connection): it
// is abandoned and counted.
func TestCloseAbandonsStateHandler(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	f := dial(t, tunnel.WithReconnect(time.Hour, time.Hour), tunnel.WithStateHandler(func(s knx.State, _ error) {
		if s == knx.StateReconnecting {
			entered <- struct{}{}
			<-release
		}
	}))
	t.Cleanup(func() { close(release) })
	f.lose()
	select {
	case <-entered:
	case <-time.After(wait):
		t.Fatal("no reconnection")
	}
	done := make(chan struct{})
	go func() { f.c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return while the state handler blocks")
	}
	if n := settled(func() int { return f.c.Stats().Abandoned }); n != 1 {
		t.Errorf("Stats().Abandoned = %d, want 1", n)
	}
}

// C4: Close called from the state handler returns.
func TestCloseFromStateHandler(t *testing.T) {
	var conn atomic.Pointer[tunnel.Conn]
	closed := make(chan struct{})
	p := fakeknx.Listen(t)
	type res struct {
		c   *tunnel.Conn
		err error
	}
	rc := make(chan res, 1)
	go func() {
		c, err := tunnel.Dial(t.Context(), p.String(), tunnel.WithConnectTimeout(wait), tunnel.WithReconnect(time.Hour, time.Hour),
			tunnel.WithStateHandler(func(s knx.State, _ error) {
				if s == knx.StateReconnecting {
					conn.Load().Close()
					close(closed)
				}
			}))
		rc <- res{c, err}
	}()
	req, d := fakeknx.Expect[*knxnetip.ConnectRequest](p, wait)
	ctrl := req.Control.Addr
	if req.Control.IsRouteBack() {
		ctrl = d.From
	}
	p.Send(ctrl, &knxnetip.ConnectResponse{Channel: 7, Data: p.HPAI(), CRD: knxnetip.CRD{Type: knxnetip.TunnelConnection, Address: tunnelAddr}})
	r := <-rc
	if r.err != nil {
		t.Fatal(r.err)
	}
	conn.Store(r.c)
	p.Send(ctrl, &knxnetip.DisconnectRequest{Channel: 7, Control: p.HPAI()})
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close from the state handler did not return")
	}
}

type warnLogger struct {
	knx.Logger
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (l *warnLogger) Warnf(string, ...any) {
	if l.armed.Load() {
		select {
		case l.entered <- struct{}{}:
		default:
		}
		<-l.release
	}
}

// C11: Close does not wait for a logger that does not return (here the
// warning that the connection was lost): it is abandoned and counted.
func TestCloseAbandonsLogger(t *testing.T) {
	l := &warnLogger{Logger: knx.NopLogger(), entered: make(chan struct{}, 1), release: make(chan struct{})}
	f := dial(t, tunnel.WithReconnect(time.Hour, time.Hour), tunnel.WithLogger(l))
	t.Cleanup(func() { close(l.release) })
	l.armed.Store(true)
	f.lose()
	select {
	case <-l.entered:
	case <-time.After(wait):
		t.Fatal("no warning")
	}
	done := make(chan struct{})
	go func() { f.c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return while the logger blocks")
	}
	if n := settled(func() int { return f.c.Stats().Abandoned }); n != 1 {
		t.Errorf("Stats().Abandoned = %d, want 1", n)
	}
}

// dropMetrics blocks in OnFrameReceived while armed, until released, and
// records the addresses of OnDropped "reports".
type dropMetrics struct {
	knx.NopMetrics
	armed   atomic.Bool
	release chan struct{}
	mu      sync.Mutex
	at      []net.Addr
}

func (m *dropMetrics) OnFrameReceived(net.Addr, uint16, int) {
	if m.armed.Load() {
		<-m.release
	}
}

func (m *dropMetrics) OnDropped(a net.Addr, reason string) {
	if reason != "reports" {
		return
	}
	m.mu.Lock()
	m.at = append(m.at, a)
	m.mu.Unlock()
}

// The reports the reporter drops are announced through OnDropped
// "reports" for the server's address.
func TestReportsDroppedForServer(t *testing.T) {
	m := &dropMetrics{release: make(chan struct{})}
	f := dial(t, tunnel.WithMetrics(m), tunnel.WithQueueSize(1))
	m.armed.Store(true)
	// Each indication is answered by an acknowledgement after the reader
	// took it: the datagrams do not pile up in the receive buffer.
	for i := 0; f.c.Stats().ReportsDropped == 0; i++ {
		if i == 4*report.Queue {
			t.Fatalf("no report dropped after %d indications", i)
		}
		f.inbound(uint8(i), indication(byte(i)))
		fakeknx.Expect[*knxnetip.TunnellingAck](f.p, wait)
	}
	m.armed.Store(false)
	close(m.release)
	f.c.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	want := net.UDPAddrFromAddrPort(f.p.Addr())
	if len(m.at) != 1 || m.at[0].String() != want.String() {
		t.Fatalf("OnDropped reports for %v, want [%v]", m.at, want)
	}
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
