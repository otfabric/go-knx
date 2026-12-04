// SPDX-License-Identifier: MIT

package guard

import (
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"

	"github.com/otfabric/go-knx"
)

// recorder keeps the entries logged at error level.
type recorder struct {
	knx.Logger
	entries []string
}

func (r *recorder) Errorf(format string, a ...any) {
	r.entries = append(r.entries, fmt.Sprintf(format, a...))
}

// faults are calls that do not return normally, each with the text the
// value it ends with holds.
var faults = map[string]struct {
	call func()
	text string
}{
	"index out of range": {func() {
		var none []int
		_ = none[len(none)+1]
	}, "index out of range"},
	"interface conversion": {func() {
		var v any = "telegram"
		_ = v.(fmt.Stringer)
	}, "interface conversion"},
	"division": {func() {
		var none []int
		_ = 7 / len(none)
	}, "integer divide by zero"},
}

func TestRun(t *testing.T) {
	called := false
	if fail := Run("client.OnTelegram", func() { called = true }); fail != nil || !called {
		t.Fatalf("a call that returns: failure %v, called %t", fail, called)
	}
	for name, fault := range faults {
		t.Run(name, func(t *testing.T) {
			after := false
			fail := Run("server.Subscribe", func() {
				defer func() { after = true }()
				fault.call()
			})
			if fail == nil {
				t.Fatal("no failure for a call that does not return normally")
			}
			if !after {
				t.Error("the deferred calls of the callback did not run")
			}
			value, ok := fail.Value.(error)
			if fail.Name != "server.Subscribe" || !ok || !strings.Contains(value.Error(), fault.text) {
				t.Errorf("failure %q with %v, want server.Subscribe with an error holding %q", fail.Name, fail.Value, fault.text)
			}
			if want := fmt.Sprintf("server.Subscribe did not return normally: %v", fail.Value); fail.Error() != want {
				t.Errorf("Error() = %q, want %q", fail.Error(), want)
			}
			if !strings.Contains(string(fail.Stack), "guard.TestRun") && !strings.Contains(string(fail.Stack), "guard.init") {
				t.Errorf("the stack does not name the caller:\n%s", fail.Stack)
			}
		})
	}
}

func TestReport(t *testing.T) {
	r := &recorder{Logger: knx.NopLogger()}
	Report(r, nil)
	Report(nil, &Failure{Name: "x"})
	if len(r.entries) != 0 {
		t.Fatalf("logged %q for no failure", r.entries)
	}
	fail := Run("device.Device.Handle", faults["division"].call)
	Report(r, fail)
	if len(r.entries) != 1 {
		t.Fatalf("%d entries, want 1", len(r.entries))
	}
	got := r.entries[0]
	if !strings.HasPrefix(got, "device.Device.Handle did not return normally: runtime error: integer divide by zero\n") || !strings.Contains(got, "guard.Run") {
		t.Errorf("entry without the call, its value or its stack:\n%s", got)
	}
}

// TestRunGoexit: a call that ends its goroutine with runtime.Goexit is a
// Failure with ErrGoexit, its deferred calls run, and the goroutine of the
// caller goes on.
func TestRunGoexit(t *testing.T) {
	after := false
	fail := Run("server.Subscribe", func() {
		defer func() { after = true }()
		runtime.Goexit()
	})
	if fail == nil || fail.Value != ErrGoexit || fail.Name != "server.Subscribe" {
		t.Fatalf("failure %+v, want server.Subscribe with ErrGoexit", fail)
	}
	if !after {
		t.Error("the deferred calls of the callback did not run")
	}
	if !strings.Contains(fail.Error(), "runtime.Goexit") {
		t.Errorf("Error() = %q does not name runtime.Goexit", fail.Error())
	}
	// This goroutine is still running: the next call works.
	if fail := Run("server.Subscribe", func() {}); fail != nil {
		t.Errorf("a call that returns after a Goexit: %v", fail)
	}
}

// panicky panics in every method.
type panicky struct{}

func (panicky) OnConnect(net.Addr, uint8)             { panic("OnConnect") }
func (panicky) OnDisconnect(net.Addr, uint8, error)   { panic("OnDisconnect") }
func (panicky) OnFrameSent(net.Addr, uint16, int)     { panic("OnFrameSent") }
func (panicky) OnFrameReceived(net.Addr, uint16, int) { panic("OnFrameReceived") }
func (panicky) OnDecodeError(net.Addr, error)         { panic("OnDecodeError") }
func (panicky) OnRetransmit(net.Addr, uint8)          { panic("OnRetransmit") }
func (panicky) OnDropped(net.Addr, string)            { panic("OnDropped") }

// TestMetrics: every method of a guarded Metrics recovers its panic and
// logs it with the method's name; metrics that collect nothing are not
// wrapped.
func TestMetrics(t *testing.T) {
	r := &recorder{Logger: knx.NopLogger()}
	m := Metrics(panicky{}, r)
	if Metrics(m, r) != m {
		t.Error("a guarded Metrics is wrapped again")
	}
	m.OnConnect(nil, 1)
	m.OnDisconnect(nil, 1, nil)
	m.OnFrameSent(nil, 0, 0)
	m.OnFrameReceived(nil, 0, 0)
	m.OnDecodeError(nil, nil)
	m.OnRetransmit(nil, 1)
	m.OnDropped(nil, "x")
	names := []string{"OnConnect", "OnDisconnect", "OnFrameSent", "OnFrameReceived", "OnDecodeError", "OnRetransmit", "OnDropped"}
	if len(r.entries) != len(names) {
		t.Fatalf("%d entries, want %d", len(r.entries), len(names))
	}
	for i, n := range names {
		if want := "knx.Metrics." + n + " did not return normally: " + n + "\n"; !strings.HasPrefix(r.entries[i], want) {
			t.Errorf("entry %d = %q, want prefix %q", i, r.entries[i], want)
		}
	}
	for _, nop := range []knx.Metrics{nil, knx.NopMetrics{}, &knx.NopMetrics{}} {
		if !IsNop(nop) || Metrics(nop, r) != nop {
			t.Errorf("%T: IsNop %t, wrapped", nop, IsNop(nop))
		}
	}
	if IsNop(m) {
		t.Error("IsNop of a guarded Metrics")
	}
	// A nil logger: the panic is still recovered.
	Metrics(panicky{}, nil).OnDropped(nil, "x")
}

// panickyLogger panics in every method.
type panickyLogger struct{ calls *int }

func (l panickyLogger) Debugf(string, ...any) { *l.calls++; panic("Debugf") }
func (l panickyLogger) Infof(string, ...any)  { *l.calls++; panic("Infof") }
func (l panickyLogger) Warnf(string, ...any)  { *l.calls++; panic("Warnf") }
func (l panickyLogger) Errorf(string, ...any) { *l.calls++; panic("Errorf") }

// badValue panics when it is formatted outside fmt's own recovery.
type badValue struct{}

func (badValue) String() string { panic("String") }

// TestLogger: every method of a guarded Logger recovers its panic and
// drops the entry, a panic in the formatting of a logged value included;
// a no-op logger is not wrapped, nil becomes one, and a guarded logger is
// not wrapped again.
func TestLogger(t *testing.T) {
	calls := 0
	l := Logger(panickyLogger{&calls})
	if Logger(l) != l {
		t.Error("a guarded Logger is wrapped again")
	}
	l.Debugf("x")
	l.Infof("x")
	l.Warnf("x")
	l.Errorf("x")
	if calls != 4 {
		t.Fatalf("%d calls, want 4", calls)
	}
	// A logger that formats with a function that does not recover.
	Logger(formatting{}).Debugf("%s", badValue{})
	if Logger(nil) != knx.NopLogger() || Logger(knx.NopLogger()) != knx.NopLogger() {
		t.Error("a no-op logger is wrapped")
	}
	// Report through a guarded logger that panics returns.
	Report(l, &Failure{Name: "x", Value: "y"})
}

// formatting formats its arguments with String, which fmt would recover.
type formatting struct{ knx.Logger }

func (formatting) Debugf(_ string, a ...any) { _ = a[0].(fmt.Stringer).String() }
