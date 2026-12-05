// SPDX-License-Identifier: MIT

package report

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
)

const wait = 2 * time.Second

// recorder records the calls of a logger and metrics; block, while set,
// holds the first Debugf until it is closed; goexit makes Debugf "exit"
// call runtime.Goexit.
type recorder struct {
	mu      sync.Mutex
	calls   []string
	block   chan struct{}
	entered chan struct{}
	at      []net.Addr // the addresses of OnDropped
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	r.calls = append(r.calls, s)
	r.mu.Unlock()
}

func (r *recorder) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func (r *recorder) Debugf(f string, a ...any) {
	if f == "block" && r.block != nil {
		r.entered <- struct{}{}
		<-r.block
	}
	if f == "exit" {
		runtime.Goexit()
	}
	r.add("D " + fmt.Sprintf(f, a...))
}
func (r *recorder) Infof(f string, a ...any) { r.add("I " + fmt.Sprintf(f, a...)) }
func (r *recorder) Warnf(f string, a ...any) { r.add("W " + fmt.Sprintf(f, a...)) }
func (r *recorder) Errorf(f string, a ...any) {
	r.add("E " + strings.SplitN(fmt.Sprintf(f, a...), "\n", 2)[0])
}

func (r *recorder) OnConnect(net.Addr, uint8)             { r.add("connect") }
func (r *recorder) OnDisconnect(net.Addr, uint8, error)   { r.add("disconnect") }
func (r *recorder) OnFrameSent(net.Addr, uint16, int)     { r.add("sent") }
func (r *recorder) OnFrameReceived(net.Addr, uint16, int) { r.add("received") }
func (r *recorder) OnDecodeError(net.Addr, error)         { r.add("decode") }
func (r *recorder) OnRetransmit(net.Addr, uint8)          { r.add("retransmit") }
func (r *recorder) OnDropped(a net.Addr, reason string) {
	r.mu.Lock()
	r.at = append(r.at, a)
	r.mu.Unlock()
	r.add("dropped " + reason)
}

func all(l knx.Logger, m knx.Metrics) {
	l.Debugf("d%d", 1)
	l.Infof("i")
	l.Warnf("w")
	l.Errorf("e")
	m.OnConnect(nil, 1)
	m.OnDisconnect(nil, 1, errors.New("x"))
	m.OnFrameSent(nil, 1, 1)
	m.OnFrameReceived(nil, 1, 1)
	m.OnDecodeError(nil, errors.New("x"))
	m.OnRetransmit(nil, 1)
	m.OnDropped(nil, "r")
}

var want = []string{"D d1", "I i", "W w", "E e", "connect", "disconnect", "sent", "received", "decode", "retransmit", "dropped r"}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestReporter: between Start and Stop every call is made on the
// reporter, in order, and idle runs when the queue is empty; before Start
// and after Stop the calls are made directly.
func TestReporter(t *testing.T) {
	rec := &recorder{}
	idle := make(chan struct{}, 64)
	r := New("x: ", rec, rec, nil, func() { idle <- struct{}{} })
	all(r.Logger(), r.Metrics())
	if got := rec.got(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("before Start: %v", got)
	}
	rec.mu.Lock()
	rec.calls = nil
	rec.mu.Unlock()
	r.Start()
	all(r.Logger(), r.Metrics())
	if !r.Flush() {
		t.Fatal("Flush on a running reporter")
	}
	r.Stop(time.Now().Add(wait))
	if got := rec.got(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("on the reporter: %v", got)
	}
	if len(idle) == 0 {
		t.Fatal("idle not called")
	}
	if r.Flush() {
		t.Fatal("Flush after Stop")
	}
	r.Stop(time.Now()) // a second Stop returns
	if r.Dropped() != 0 || r.Abandoned() != 0 {
		t.Fatalf("Dropped %d, Abandoned %d", r.Dropped(), r.Abandoned())
	}
}

// TestReporterNop: a logger and metrics that do nothing are not wrapped.
func TestReporterNop(t *testing.T) {
	r := New("x: ", knx.NopLogger(), knx.NopMetrics{}, nil, nil)
	if r.Logger() != knx.NopLogger() {
		t.Error("Logger wraps the nop logger")
	}
	if _, ok := r.Metrics().(knx.NopMetrics); !ok {
		t.Error("Metrics wraps the nop metrics")
	}
}

// TestReporterDrops: reports that find the queue full are dropped,
// counted, and announced at warning level and through OnDropped once the
// reporter caught up, for the local address (nil without one).
func TestReporterDrops(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3671}
	t.Run("local", func(t *testing.T) { reporterDrops(t, func() net.Addr { return addr }, addr) })
	t.Run("no local", func(t *testing.T) { reporterDrops(t, nil, nil) })
}

func reporterDrops(t *testing.T, local func() net.Addr, want net.Addr) {
	rec := &recorder{block: make(chan struct{}), entered: make(chan struct{}, 1)}
	r := New("x: ", rec, rec, local, nil)
	r.Start()
	l := r.Logger()
	l.Debugf("block")
	<-rec.entered
	for range Queue + 5 {
		l.Infof("i")
	}
	close(rec.block)
	r.Stop(time.Now().Add(wait))
	if n := r.Dropped(); n != 5 {
		t.Fatalf("Dropped() = %d, want 5", n)
	}
	got := rec.got()
	if !strings.Contains(strings.Join(got, "\n"), "W x: 5 reports to the logger, metrics or event hook dropped") {
		t.Errorf("no warning in %d calls", len(got))
	}
	if got[len(got)-1] != "dropped reports" {
		t.Errorf("last call %q, want OnDropped reports", got[len(got)-1])
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.at) != 1 || rec.at[0] != want {
		t.Errorf("OnDropped for %v, want [%v]", rec.at, want)
	}
}

// TestReporterStopAbandons: Stop waits until its deadline; then the call
// in progress is abandoned and counted until it returns, and the reports
// queued behind it are dropped without a call.
func TestReporterStopAbandons(t *testing.T) {
	rec := &recorder{block: make(chan struct{}), entered: make(chan struct{}, 1)}
	r := New("x: ", rec, rec, nil, nil)
	r.Start()
	l := r.Logger()
	l.Debugf("block")
	<-rec.entered
	l.Infof("a")
	l.Infof("b")
	start := time.Now()
	r.Stop(start.Add(50 * time.Millisecond))
	if time.Since(start) < 50*time.Millisecond {
		t.Fatal("Stop returned before its deadline")
	}
	if n := r.Abandoned(); n != 1 {
		t.Fatalf("Abandoned() = %d, want 1", n)
	}
	if n := r.AbandonedTotal(); n != 1 {
		t.Fatalf("AbandonedTotal() = %d, want 1", n)
	}
	close(rec.block)
	eventually(t, "the abandoned call to end", func() bool { return r.Abandoned() == 0 })
	if n := r.AbandonedTotal(); n != 1 {
		t.Errorf("AbandonedTotal() = %d after the call returned, want 1 still", n)
	}
	eventually(t, "the queued reports to be dropped", func() bool { return r.Dropped() == 2 })
	for _, c := range rec.got() {
		if c == "I a" || c == "I b" {
			t.Fatalf("a report queued behind the abandoned call was made: %q", c)
		}
	}
}

// TestReporterGoexit: a logger method that calls runtime.Goexit ends that
// goroutine only; the reporter goes on and logs the exit.
func TestReporterGoexit(t *testing.T) {
	rec := &recorder{}
	r := New("x: ", rec, rec, nil, nil)
	r.Start()
	l := r.Logger()
	l.Debugf("exit")
	l.Infof("after")
	r.Stop(time.Now().Add(wait))
	got := strings.Join(rec.got(), "\n")
	if !strings.Contains(got, "I after") || !strings.Contains(got, "E knx.Logger or knx.Metrics on a reporter did not return normally") {
		t.Fatalf("calls:\n%s", got)
	}
}

// panicLog panics in Debugf: the logger given to New is guarded already,
// so a panic there is the library's.
type panicLog struct{ knx.Logger }

func (panicLog) Debugf(string, ...any) { panic("the library") }

// TestReporterDoesNotContainALibraryPanic: a panic that is not the
// application's is not recovered by the reporter.
func TestReporterDoesNotContainALibraryPanic(t *testing.T) {
	r := &Reporter{log: panicLog{knx.NopLogger()}, met: knx.NopMetrics{}, q: make(chan entry, 1), done: make(chan struct{}), stop: make(chan struct{})}
	r.q <- entry{op: opDebugf, format: "x"}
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
	case <-time.After(wait):
		t.Fatal("the reporter did not end")
	}
}
