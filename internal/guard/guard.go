// SPDX-License-Identifier: MIT

// Package guard is how the library calls code of the application on its
// own goroutines: a telegram callback of a client, a tap of a server, the
// change handler of a virtual device, a decision or an event hook of a
// server. A call that does not return normally, because it panicked or
// called runtime.Goexit, is stopped where the library makes it and turned
// into a Failure, which the caller logs with Report once it holds no
// lock, so that the goroutine, and with it the reader or the server, goes
// on as if the call had returned.
//
// Metrics wraps a knx.Metrics so that a panic in one of its methods is
// recovered and logged in the same way; Logger wraps a knx.Logger so that a
// panic in one of its methods drops the entry.
package guard

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"runtime/debug"
	"sync"

	"github.com/otfabric/go-knx"
)

// ErrGoexit is the Value of a Failure whose call ended its goroutine with
// runtime.Goexit.
var ErrGoexit = errors.New("the call ended its goroutine (runtime.Goexit)")

// Failure is a call of application code that did not return normally.
type Failure struct {
	// Name says what was called, for example "client.OnTelegram".
	Name string
	// Value is the value the call ended with: the value of the panic, or
	// ErrGoexit.
	Value any
	// Stack is the stack of the goroutine where the call ended.
	Stack []byte
}

// Error describes the call, for example
// "client.OnTelegram did not return normally: index out of range".
func (f *Failure) Error() string {
	return fmt.Sprintf("%s did not return normally: %v", f.Name, f.Value)
}

// Run calls fn, the application code that name names, and waits for it.
// It returns nil when fn returns, and the Failure when it does not. fn
// runs on a goroutine of its own, so that runtime.Goexit in it ends that
// goroutine only: recover does not see a Goexit, and the goroutine of the
// caller (a reader, an accept loop) would end with it. Run does not log:
// the caller gives the Failure to Report once it holds no lock.
func Run(name string, fn func()) *Failure {
	fail, _ := RunUntil(name, nil, nil, fn)
	return fail
}

// Calls counts the calls of application code that a component stopped
// waiting for (RunUntil) and that have not returned yet: the execution it
// abandoned. The zero value is ready to use.
type Calls struct {
	mu        sync.Mutex
	abandoned int
}

// Abandoned returns how many calls were abandoned and still run.
func (c *Calls) Abandoned() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.abandoned
}

// call is one call of RunUntil; Calls.mu guards it.
type call struct{ abandoned, finished bool }

// RunUntil is Run, except that it stops waiting for fn when stop is
// closed: fn is then abandoned. It goes on on its goroutine, counted in
// calls until it returns, and what it does after it is the caller's no
// more: RunUntil returns abandoned true and no Failure. When stop is
// closed already fn is not called and RunUntil returns abandoned true.
// A nil stop waits for fn; a nil calls counts nothing.
func RunUntil(name string, stop <-chan struct{}, calls *Calls, fn func()) (fail *Failure, abandoned bool) {
	select {
	case <-stop:
		return nil, true
	default:
	}
	if calls == nil {
		calls = &Calls{}
	}
	st := &call{}
	done := make(chan *Failure, 1)
	go func() {
		returned := false
		defer func() {
			var f *Failure
			if r := recover(); r != nil {
				f = &Failure{Name: name, Value: r, Stack: debug.Stack()}
			} else if !returned {
				f = &Failure{Name: name, Value: ErrGoexit, Stack: debug.Stack()}
			}
			calls.mu.Lock()
			st.finished = true
			if st.abandoned {
				calls.abandoned--
			}
			calls.mu.Unlock()
			done <- f
		}()
		fn()
		returned = true
	}()
	select {
	case f := <-done:
		return f, false
	case <-stop:
	}
	calls.mu.Lock()
	if st.finished {
		// It returned while the wait ended: its result stands.
		calls.mu.Unlock()
		return <-done, false
	}
	st.abandoned = true
	calls.abandoned++
	calls.mu.Unlock()
	return nil, true
}

// Report logs fail through l at error level, with the value the call
// ended with and its stack. A nil fail or a nil l logs nothing.
func Report(l knx.Logger, fail *Failure) {
	if fail == nil || l == nil {
		return
	}
	l.Errorf("%v\n%s", fail, fail.Stack)
}

// Metrics returns m with every method guarded: a panic in it is recovered
// and logged through l at error level (as "knx.Metrics.OnDropped did not
// return normally: ..."), and the library goes on as if the method had
// returned. The methods still run on the goroutine of the library that
// calls them, without a goroutine of their own: a method that calls
// runtime.Goexit ends that goroutine. Metrics that collect nothing (IsNop)
// are returned as they are.
func Metrics(m knx.Metrics, l knx.Logger) knx.Metrics {
	if _, ok := m.(safeMetrics); ok || IsNop(m) {
		return m
	}
	if l == nil {
		l = knx.NopLogger()
	}
	return safeMetrics{m: m, l: l}
}

// IsNop reports whether m collects nothing: nil or knx.NopMetrics. The
// library builds the arguments of the per-frame callbacks only for other
// values, so that nothing is allocated for them when metrics are unset.
func IsNop(m knx.Metrics) bool {
	switch m.(type) {
	case nil, knx.NopMetrics, *knx.NopMetrics:
		return true
	}
	return false
}

type safeMetrics struct {
	m knx.Metrics
	l knx.Logger
}

// recovered logs a panic of the method name; every method defers it.
func (s safeMetrics) recovered(name string) {
	if r := recover(); r != nil {
		Report(s.l, &Failure{Name: "knx.Metrics." + name, Value: r, Stack: debug.Stack()})
	}
}

func (s safeMetrics) OnConnect(remote net.Addr, channel uint8) {
	defer s.recovered("OnConnect")
	s.m.OnConnect(remote, channel)
}

func (s safeMetrics) OnDisconnect(remote net.Addr, channel uint8, err error) {
	defer s.recovered("OnDisconnect")
	s.m.OnDisconnect(remote, channel, err)
}

func (s safeMetrics) OnFrameSent(remote net.Addr, service uint16, size int) {
	defer s.recovered("OnFrameSent")
	s.m.OnFrameSent(remote, service, size)
}

func (s safeMetrics) OnFrameReceived(remote net.Addr, service uint16, size int) {
	defer s.recovered("OnFrameReceived")
	s.m.OnFrameReceived(remote, service, size)
}

func (s safeMetrics) OnDecodeError(remote net.Addr, err error) {
	defer s.recovered("OnDecodeError")
	s.m.OnDecodeError(remote, err)
}

func (s safeMetrics) OnRetransmit(remote net.Addr, channel uint8) {
	defer s.recovered("OnRetransmit")
	s.m.OnRetransmit(remote, channel)
}

func (s safeMetrics) OnDropped(remote net.Addr, reason string) {
	defer s.recovered("OnDropped")
	s.m.OnDropped(remote, reason)
}

// Logger returns l with every method guarded: a panic in it, or in the
// formatting of a value it logs (the Error or String method of an
// application's value), is recovered and the entry is dropped, and the
// library goes on as if the method had returned. Nothing is logged about
// it: the logger that failed is the one it would go to. The methods still
// run on the goroutine of the library that calls them: a method that calls
// runtime.Goexit ends that goroutine, which the library's workers contain
// themselves. A nil l is knx.NopLogger(); a no-op logger is returned as it
// is.
func Logger(l knx.Logger) knx.Logger {
	switch l.(type) {
	case nil:
		return knx.NopLogger()
	case safeLogger:
		return l
	}
	if reflect.TypeOf(l) == nopLoggerType {
		return l
	}
	return safeLogger{l: l}
}

var nopLoggerType = reflect.TypeOf(knx.NopLogger())

type safeLogger struct{ l knx.Logger }

// dropped recovers a panic of the logger; every method defers it.
func dropped() { _ = recover() }

func (s safeLogger) Debugf(f string, a ...any) {
	defer dropped()
	s.l.Debugf(f, a...)
}

func (s safeLogger) Infof(f string, a ...any) {
	defer dropped()
	s.l.Infof(f, a...)
}

func (s safeLogger) Warnf(f string, a ...any) {
	defer dropped()
	s.l.Warnf(f, a...)
}

func (s safeLogger) Errorf(f string, a ...any) {
	defer dropped()
	s.l.Errorf(f, a...)
}
