// SPDX-License-Identifier: MIT

package server_test

import (
	"errors"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/internal/leak"
	"github.com/otfabric/go-knx/server"
)

// badDescription is a DESCRIPTION_REQUEST without its HPAI: its header is
// valid, so a TCP connection stays aligned, and it does not decode.
var badDescription = []byte{0x06, 0x10, 0x02, 0x03, 0x00, 0x06}

// failingLogger panics, or calls runtime.Goexit, in every entry whose
// format starts with match, once armed; it says so on failed.
type failingLogger struct {
	match  string
	goexit bool
	armed  atomic.Bool
	failed chan struct{}
	n      atomic.Int32
}

func newFailingLogger(match string, goexit bool) *failingLogger {
	return &failingLogger{match: match, goexit: goexit, failed: make(chan struct{}, 64)}
}

func (l *failingLogger) entry(f string) {
	if !l.armed.Load() || !strings.HasPrefix(f, l.match) {
		return
	}
	l.n.Add(1)
	select {
	case l.failed <- struct{}{}:
	default:
	}
	if l.goexit {
		runtime.Goexit()
	}
	panic("logger")
}

func (l *failingLogger) Debugf(f string, _ ...any) { l.entry(f) }
func (l *failingLogger) Infof(f string, _ ...any)  { l.entry(f) }
func (l *failingLogger) Warnf(f string, _ ...any)  { l.entry(f) }
func (l *failingLogger) Errorf(f string, _ ...any) { l.entry(f) }

// exitOnDecodeError calls runtime.Goexit in OnDecodeError, once armed.
type exitOnDecodeError struct {
	knx.NopMetrics
	armed  atomic.Bool
	failed chan struct{}
}

func (m *exitOnDecodeError) OnDecodeError(net.Addr, error) {
	if m.armed.Load() {
		m.failed <- struct{}{}
		runtime.Goexit()
	}
}

// served fails the test unless s answers a description request over UDP
// and carries a telegram between two tunnelling clients.
func served(t *testing.T, s *server.Server) {
	t.Helper()
	if friendlyName(t, s) == "" {
		t.Fatal("no description")
	}
	other := dialTunnel(t, s)
	r := dialRaw(t, s)
	r.request(0, write(ga, 7))
	if !r.confirmed(nil) {
		t.Fatal("telegram refused")
	}
	if f := receive(t, other); lastOctet(f) != 7 {
		t.Fatalf("delivered %v", f)
	}
}

// TestLoggerFailsOnTheReadLoop (C10): a knx.Logger that panics or calls
// runtime.Goexit on the UDP read loop, on an entry a peer's undecodable
// datagram causes, does not stop the server: the panic drops the entry,
// the Goexit ends a read loop that the server replaces, and the server
// reads on. Up to v0.17.0 the panic ended the process and the Goexit the
// read loop.
func TestLoggerFailsOnTheReadLoop(t *testing.T) {
	for _, goexit := range []bool{false, true} {
		name := "panic"
		if goexit {
			name = "Goexit"
		}
		t.Run(name, func(t *testing.T) {
			leak.Check(t)
			l := newFailingLogger("server: drop datagram", goexit)
			s, _ := start(t, server.WithLogger(l))
			l.armed.Store(true)
			p := fakeknx.Listen(t)
			for range 3 {
				p.SendRaw(addrOf(s), badDescription)
				recv(t, l.failed, "the logger called")
				if friendlyName(t, s) == "" {
					t.Fatal("no description")
				}
			}
			served(t, s)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestMetricsGoexitOnTheReadLoop (C10): a knx.Metrics method that calls
// runtime.Goexit on the UDP read loop ends a read loop that the server
// replaces. Up to v0.17.0 it ended the server's only UDP read loop.
func TestMetricsGoexitOnTheReadLoop(t *testing.T) {
	leak.Check(t)
	m := &exitOnDecodeError{failed: make(chan struct{}, 1)}
	s, _ := start(t, server.WithMetrics(m))
	m.armed.Store(true)
	p := fakeknx.Listen(t)
	for range 3 {
		p.SendRaw(addrOf(s), badDescription)
		recv(t, m.failed, "OnDecodeError called")
		if friendlyName(t, s) == "" {
			t.Fatal("no description")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestLoggerFailsOnATCPConnection (C10): a knx.Logger that panics on a TCP
// connection's goroutine drops the entry and the connection is served on;
// one that calls runtime.Goexit ends that connection only, which releases
// its slot: new TCP connections and UDP clients are served.
func TestLoggerFailsOnATCPConnection(t *testing.T) {
	for _, goexit := range []bool{false, true} {
		name := "panic"
		if goexit {
			name = "Goexit"
		}
		t.Run(name, func(t *testing.T) {
			leak.Check(t)
			l := newFailingLogger("server: drop frame", goexit)
			s, _ := start(t, server.WithLogger(l), server.WithTCP(true))
			l.armed.Store(true)
			// More than the TCP limit, one after another: each slot is
			// released.
			for range 8 {
				r := dialTCPRaw(t, s)
				r.describe()
				if err := r.send(badDescription); err != nil {
					t.Fatal(err)
				}
				recv(t, l.failed, "the logger called")
				if goexit {
					if _, err := r.next(); err == nil {
						t.Fatal("the connection was served on after its goroutine ended")
					}
				} else {
					r.describe()
				}
				_ = r.c.Close()
			}
			served(t, s)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestLoggerGoexitOnTheJanitor (C10): a knx.Logger that calls
// runtime.Goexit on the janitor, as it reports a connection it closed for
// want of a heartbeat, ends a janitor that the server replaces: the next
// such connection is closed too. Up to v0.17.0 the janitor ended, and
// connections without heartbeat stayed.
func TestLoggerGoexitOnTheJanitor(t *testing.T) {
	leak.Check(t)
	ev := newEvents()
	l := newFailingLogger("server: channel %d disconnected", true)
	s, _ := start(t, server.WithLogger(l), server.WithEvents(ev.hook), server.WithConnectionAliveTime(50*time.Millisecond))
	l.armed.Store(true)
	for i := range 3 {
		dialRaw(t, s) // never sends a heartbeat
		if e := ev.wait(t, server.EventDisconnected); e.Reason != server.ReasonHeartbeat {
			t.Fatalf("connection %d: disconnected for %v", i, e.Reason)
		}
		recv(t, l.failed, "the logger called")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestCloseWhileAWorkerExits: a worker whose application code calls
// runtime.Goexit while the server closes is not replaced, and Close
// returns with every worker ended.
func TestCloseWhileAWorkerExits(t *testing.T) {
	leak.Check(t)
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	m := &gatedDecodeError{gate: gate, entered: entered}
	s, _ := start(t, server.WithMetrics(m))
	m.armed.Store(true)
	fakeknx.Listen(t).SendRaw(addrOf(s), badDescription)
	recv(t, entered, "OnDecodeError called")
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	// Close waits for the read loop, which is in OnDecodeError; it calls
	// runtime.Goexit once released, after Close began.
	recv(t, s.ClosingCh(), "Close began")
	close(gate)
	if err := recv(t, closed, "Close"); err != nil && !errors.Is(err, knx.ErrClosed) {
		t.Fatal(err)
	}
}

type gatedDecodeError struct {
	knx.NopMetrics
	armed   atomic.Bool
	gate    chan struct{}
	entered chan struct{}
}

func (m *gatedDecodeError) OnDecodeError(net.Addr, error) {
	if m.armed.Load() {
		m.entered <- struct{}{}
		<-m.gate
		runtime.Goexit()
	}
}
