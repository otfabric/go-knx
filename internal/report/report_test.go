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
	// blockRecv, while set, holds OnFrameReceived (an ordinary metric)
	// and blockDecode OnDecodeError (a security one) until it is closed;
	// each signals recvIn or decodeIn when it is held.
	blockRecv, recvIn     chan struct{}
	blockDecode, decodeIn chan struct{}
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

func (r *recorder) OnConnect(net.Addr, uint8)           { r.add("connect") }
func (r *recorder) OnDisconnect(net.Addr, uint8, error) { r.add("disconnect") }
func (r *recorder) OnFrameSent(net.Addr, uint16, int)   { r.add("sent") }
func (r *recorder) OnFrameReceived(net.Addr, uint16, int) {
	if r.blockRecv != nil {
		select {
		case r.recvIn <- struct{}{}:
		default:
		}
		<-r.blockRecv
	}
	r.add("received")
}

func (r *recorder) OnDecodeError(net.Addr, error) {
	if r.blockDecode != nil {
		select {
		case r.decodeIn <- struct{}{}:
		default:
		}
		<-r.blockDecode
	}
	r.add("decode")
}
func (r *recorder) OnRetransmit(net.Addr, uint8) { r.add("retransmit") }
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

// The calls of all on each lane, in order.
var (
	wantOrdinary = []string{"D d1", "I i", "W w", "E e", "sent", "received", "retransmit"}
	wantSecurity = []string{"connect", "disconnect", "decode", "dropped r"}
)

// split returns the calls of the ordinary and of the security lane.
func split(calls []string) (ord, sec []string) {
	for _, c := range calls {
		switch {
		case c == "connect" || c == "disconnect" || c == "decode" || strings.HasPrefix(c, "dropped"):
			sec = append(sec, c)
		default:
			ord = append(ord, c)
		}
	}
	return ord, sec
}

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

// TestReporter: between Start and Stop every call is made on its lane,
// each lane's in order, and idle runs when the ordinary queue is empty;
// before Start and after Stop the calls are made directly, in order.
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
	ord, sec := split(rec.got())
	if fmt.Sprint(ord) != fmt.Sprint(wantOrdinary) || fmt.Sprint(sec) != fmt.Sprint(wantSecurity) {
		t.Fatalf("on the reporter: ordinary %v, security %v", ord, sec)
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
	r := &Reporter{log: panicLog{knx.NopLogger()}, met: knx.NopMetrics{}}
	l := &lane{r: r, flush: func() {}, q: make(chan entry, 1), done: make(chan struct{}), stop: make(chan struct{})}
	l.q <- entry{op: opDebugf, format: "x"}
	got := make(chan any, 1)
	go func() {
		defer func() { got <- recover() }()
		l.run()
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

// TestReporterNopMetrics: without metrics there is no security lane: no
// goroutine of its own, nothing counted for it.
func TestReporterNopMetrics(t *testing.T) {
	r := New("x: ", &recorder{}, knx.NopMetrics{}, nil, nil)
	if r.sec != nil || len(r.lanes()) != 1 {
		t.Fatal("a security lane without metrics")
	}
	r.Start()
	r.Logger().Infof("i")
	r.Stop(time.Now().Add(wait))
	if r.SecurityDropped() != 0 {
		t.Fatal("security drops without metrics")
	}
}

// OBS-R03: ordinary traffic does not take the security lane's capacity.
// With the logger and then an ordinary metric blocked and the ordinary
// queue overflowing, the security facts are still delivered, and only
// the ordinary counter moves.
func TestReporterSecurityApartFromOrdinary(t *testing.T) {
	t.Run("blocked logger", func(t *testing.T) {
		rec := &recorder{block: make(chan struct{}), entered: make(chan struct{}, 1)}
		r := New("x: ", rec, rec, nil, nil)
		r.Start()
		r.Logger().Debugf("block")
		<-rec.entered
		securityPastOrdinary(t, r, rec, func() {
			for range Queue + 5 {
				r.Logger().Infof("i")
			}
		}, func() { close(rec.block) })
	})
	t.Run("blocked ordinary metric", func(t *testing.T) {
		rec := &recorder{blockRecv: make(chan struct{}), recvIn: make(chan struct{}, 1)}
		r := New("x: ", rec, rec, nil, nil)
		r.Start()
		r.Metrics().OnFrameReceived(nil, 1, 1)
		<-rec.recvIn
		securityPastOrdinary(t, r, rec, func() {
			for range Queue + 5 {
				r.Metrics().OnFrameSent(nil, 1, 1)
			}
		}, func() { close(rec.blockRecv) })
	})
}

func securityPastOrdinary(t *testing.T, r *Reporter, rec *recorder, flood, release func()) {
	t.Helper()
	flood()
	if n := r.Dropped(); n != 5 {
		t.Fatalf("Dropped() = %d, want 5", n)
	}
	m := r.Metrics()
	m.OnDecodeError(nil, errors.New("x"))
	m.OnDropped(nil, "authentication")
	m.OnConnect(nil, 1)
	eventually(t, "the security facts past the blocked ordinary lane", func() bool {
		_, sec := split(rec.got())
		return fmt.Sprint(sec) == fmt.Sprint([]string{"decode", "dropped authentication", "connect"})
	})
	if n := r.SecurityDropped(); n != 0 {
		t.Fatalf("SecurityDropped() = %d, want 0", n)
	}
	release()
	r.Stop(time.Now().Add(wait))
	if n := r.SecurityDropped(); n != 0 {
		t.Fatalf("SecurityDropped() = %d after Stop, want 0", n)
	}
	if n := r.Dropped(); n != 5 {
		t.Fatalf("Dropped() = %d after Stop, want 5", n)
	}
}

// OBS-R03: a flood of security facts with the security consumer blocked
// keeps memory and goroutines bounded and never makes the caller wait;
// its drops are counted for the security lane only and announced
// (security_reports, and a warning on the ordinary lane) once it caught
// up. The ordinary lane is served meanwhile.
func TestReporterSecurityFlood(t *testing.T) {
	rec := &recorder{blockDecode: make(chan struct{}), decodeIn: make(chan struct{}, 1)}
	r := New("x: ", rec, rec, nil, nil)
	r.Start()
	m := r.Metrics()
	m.OnDecodeError(nil, errors.New("held"))
	<-rec.decodeIn
	goroutines := runtime.NumGoroutine()
	start := time.Now()
	for range SecurityQueue + 7 {
		m.OnDropped(nil, "authentication")
	}
	if d := time.Since(start); d > wait/2 {
		t.Fatalf("the flood waited %v", d)
	}
	if n := runtime.NumGoroutine(); n > goroutines {
		t.Fatalf("%d goroutines during the flood, %d before", n, goroutines)
	}
	if n := r.SecurityDropped(); n != 7 {
		t.Fatalf("SecurityDropped() = %d, want 7", n)
	}
	r.Logger().Infof("ordinary")
	eventually(t, "the ordinary lane while the security lane is blocked", func() bool {
		ord, _ := split(rec.got())
		return len(ord) == 1 && ord[0] == "I ordinary"
	})
	if n := r.Dropped(); n != 0 {
		t.Fatalf("Dropped() = %d, want 0", n)
	}
	close(rec.blockDecode)
	eventually(t, "the security drops announced", func() bool {
		got := strings.Join(rec.got(), "\n")
		return strings.Contains(got, "dropped security_reports") && strings.Contains(got, "W x: 7 security reports to the metrics dropped")
	})
	r.Stop(time.Now().Add(wait))
	if r.Dropped() != 0 || r.SecurityDropped() != 7 {
		t.Fatalf("Dropped %d, SecurityDropped %d", r.Dropped(), r.SecurityDropped())
	}
}

// Stop with both lanes blocked returns at its deadline and abandons one
// call per lane.
func TestReporterStopAbandonsBothLanes(t *testing.T) {
	rec := &recorder{block: make(chan struct{}), entered: make(chan struct{}, 1), blockDecode: make(chan struct{}), decodeIn: make(chan struct{}, 1)}
	r := New("x: ", rec, rec, nil, nil)
	r.Start()
	r.Logger().Debugf("block")
	r.Metrics().OnDecodeError(nil, errors.New("held"))
	<-rec.entered
	<-rec.decodeIn
	r.Metrics().OnDropped(nil, "queued")
	start := time.Now()
	r.Stop(start.Add(50 * time.Millisecond))
	if d := time.Since(start); d < 50*time.Millisecond || d > wait {
		t.Fatalf("Stop took %v", d)
	}
	if r.Abandoned() != 2 || r.AbandonedTotal() != 2 {
		t.Fatalf("Abandoned %d, AbandonedTotal %d, want 2", r.Abandoned(), r.AbandonedTotal())
	}
	close(rec.block)
	close(rec.blockDecode)
	eventually(t, "the abandoned calls to end", func() bool { return r.Abandoned() == 0 })
	eventually(t, "the queued security report to be dropped", func() bool { return r.SecurityDropped() == 1 })
}
