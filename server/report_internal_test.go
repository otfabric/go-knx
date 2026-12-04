// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/leak"
)

// heldLog is a knx.Logger whose first entry waits for release; it keeps
// the warnings.
type heldLog struct {
	once     sync.Once
	entered  chan struct{}
	release  chan struct{}
	mu       sync.Mutex
	warnings []string
}

func (l *heldLog) Debugf(string, ...any) {
	l.once.Do(func() {
		close(l.entered)
		<-l.release
	})
}
func (l *heldLog) Infof(string, ...any) {}
func (l *heldLog) Warnf(f string, a ...any) {
	l.mu.Lock()
	l.warnings = append(l.warnings, f)
	l.mu.Unlock()
}
func (l *heldLog) Errorf(string, ...any) {}

type dropMetrics struct {
	knx.NopMetrics
	reasons chan string
}

func (m dropMetrics) OnDropped(_ net.Addr, r string) { m.reasons <- r }

// A logger that blocks holds the reports after it, up to reportQueue;
// past that they are dropped and counted, and once the reporter catches
// up it logs how many and reports OnDropped "reports".
func TestReportsDropped(t *testing.T) {
	leak.Check(t)
	l := &heldLog{entered: make(chan struct{}), release: make(chan struct{})}
	m := dropMetrics{reasons: make(chan string, 1)}
	s, err := New(WithListenAddr("127.0.0.1:0"), WithDiscovery(false), WithTCP(false), WithLogger(l), WithMetrics(m))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.o.logger.Debugf("held")
	select {
	case <-l.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the reporter did not call the logger")
	}
	const extra = 10
	for range reportQueue + extra {
		s.o.logger.Debugf("queued")
	}
	if n := s.rep.dropped.Load(); n != extra {
		t.Fatalf("%d reports dropped, want %d", n, extra)
	}
	close(l.release)
	select {
	case r := <-m.reasons:
		if r != "reports" {
			t.Fatalf("OnDropped %q, want reports", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the drops were not reported")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.warnings) != 1 || !strings.Contains(l.warnings[0], "reports to the logger, metrics or event hook dropped") {
		t.Fatalf("warnings %q", l.warnings)
	}
}

// recordLog is a knx.Logger that keeps what it is called with.
type recordLog struct {
	mu      sync.Mutex
	entries []string
	warned  chan string
}

func (l *recordLog) add(level, f string) {
	l.mu.Lock()
	l.entries = append(l.entries, level+" "+f)
	l.mu.Unlock()
	if level == "warn" && l.warned != nil {
		l.warned <- f
	}
}
func (l *recordLog) Debugf(f string, _ ...any) { l.add("debug", f) }
func (l *recordLog) Infof(f string, _ ...any)  { l.add("info", f) }
func (l *recordLog) Warnf(f string, _ ...any)  { l.add("warn", f) }
func (l *recordLog) Errorf(f string, _ ...any) { l.add("error", f) }

// recordMetrics keeps the names of the methods called.
type recordMetrics struct {
	mu    sync.Mutex
	calls []string
}

func (m *recordMetrics) add(name string)                       { m.mu.Lock(); m.calls = append(m.calls, name); m.mu.Unlock() }
func (m *recordMetrics) OnConnect(net.Addr, uint8)             { m.add("OnConnect") }
func (m *recordMetrics) OnDisconnect(net.Addr, uint8, error)   { m.add("OnDisconnect") }
func (m *recordMetrics) OnFrameSent(net.Addr, uint16, int)     { m.add("OnFrameSent") }
func (m *recordMetrics) OnFrameReceived(net.Addr, uint16, int) { m.add("OnFrameReceived") }
func (m *recordMetrics) OnDecodeError(net.Addr, error)         { m.add("OnDecodeError") }
func (m *recordMetrics) OnRetransmit(net.Addr, uint8)          { m.add("OnRetransmit") }
func (m *recordMetrics) OnDropped(net.Addr, string)            { m.add("OnDropped") }

// Before Start and after Close the server's logger and metrics are called
// by their caller: nothing is queued that no reporter would make.
func TestReportsWithoutTheReporter(t *testing.T) {
	l, m := &recordLog{}, &recordMetrics{}
	s, err := New(WithLogger(l), WithMetrics(m))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	call := func() {
		s.o.logger.Debugf("d")
		s.o.logger.Infof("i")
		s.o.logger.Warnf("w")
		s.o.logger.Errorf("e")
		s.o.metrics.OnConnect(nil, 1)
		s.o.metrics.OnDisconnect(nil, 1, nil)
		s.o.metrics.OnFrameSent(nil, 1, 1)
		s.o.metrics.OnFrameReceived(nil, 1, 1)
		s.o.metrics.OnDecodeError(nil, nil)
		s.o.metrics.OnRetransmit(nil, 1)
		s.o.metrics.OnDropped(nil, "x")
	}
	call()
	if len(l.entries) != 4 || len(m.calls) != 7 {
		t.Fatalf("before Start: %q, %q", l.entries, m.calls)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	call() // queued, and made before Close returns
	s.Close()
	call()
	l.mu.Lock()
	defer l.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if want := 3 * 7; len(m.calls) != want {
		t.Fatalf("%d metrics calls, want %d: %q", len(m.calls), want, m.calls)
	}
	warns := 0
	for _, e := range l.entries {
		if e == "warn w" {
			warns++
		}
	}
	if warns != 3 {
		t.Fatalf("%d warnings, want 3: %q", warns, l.entries)
	}
}

// The reporter logs the routing indications discarded at most once a
// second: a second count within the second is logged when it has passed.
func TestDiscardsLoggedOnceASecond(t *testing.T) {
	leak.Check(t)
	l := &recordLog{warned: make(chan string, 4)}
	s, err := New(WithListenAddr("127.0.0.1:0"), WithDiscovery(false), WithTCP(false), WithLogger(l))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	discard := func() {
		if s.rep.discarded.Add(1) == 1 {
			s.rep.send(report{op: opFlush})
		}
	}
	next := func(what string) time.Time {
		t.Helper()
		select {
		case f := <-l.warned:
			if !strings.Contains(f, "routing indications discarded") {
				t.Fatalf("warning %q", f)
			}
			return time.Now()
		case <-time.After(3 * time.Second):
			t.Fatalf("no warning %s", what)
			return time.Time{}
		}
	}
	discard()
	first := next("for the first discard")
	discard()
	discard()
	if d := next("a second later").Sub(first); d < discardLogInterval/2 {
		t.Fatalf("the second warning came %v after the first", d)
	}
	if n := s.rep.discarded.Load(); n != 0 {
		t.Fatalf("%d discards not logged", n)
	}
}

// panicLog is a knx.Logger whose Debugf panics, not guarded.
type panicLog struct{ knx.Logger }

func (panicLog) Debugf(string, ...any) { panic("the library") }

// A panic of the reporter that is not the application's (here a logger
// the library did not guard) is not contained: it goes on up.
func TestReporterDoesNotContainALibraryPanic(t *testing.T) {
	r := &reporter{log: panicLog{knx.NopLogger()}, met: knx.NopMetrics{}, q: make(chan report, 1), done: make(chan struct{})}
	r.q <- report{op: opDebugf, format: "x"}
	got := make(chan any, 1)
	go func() {
		defer func() { got <- recover() }()
		r.run()
	}()
	select {
	case p := <-got:
		if p != "the library" {
			t.Fatalf("recovered %v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the reporter did not end")
	}
}
