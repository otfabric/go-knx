// SPDX-License-Identifier: MIT

// Package report calls the application's knx.Logger and knx.Metrics for
// a component of the library (a server, a tunnel, a routing link, a
// client) on a goroutine of its own, the reporter, in the order the
// component made the calls, so that none of the component's goroutines
// (readers, timers, supervisors, senders) runs code of the application or
// waits for it. The reports wait in a queue of Queue; one that finds it
// full is dropped and counted, and the reporter logs how many at warning
// level and calls Metrics.OnDropped with the reason "reports" once it has
// caught up.
package report

import (
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/guard"
)

// Queue bounds the reports waiting for a reporter.
const Queue = 1024

// StopWait is how long Close of a component waits for the reports and
// application calls queued before it (Reporter.Stop, guard.Delivery.Stop)
// before it abandons them.
const StopWait = time.Second

type op uint8

const (
	opDebugf op = iota
	opInfof
	opWarnf
	opErrorf
	opOnConnect
	opOnDisconnect
	opOnFrameSent
	opOnFrameReceived
	opOnDecodeError
	opOnRetransmit
	opOnDropped
	opFlush // calls the idle function
)

// entry is a call of the logger or the metrics that the reporter makes.
type entry struct {
	op      op
	format  string
	args    []any
	remote  net.Addr
	channel uint8
	service uint16
	size    int
	err     error
	reason  string
}

// Reporter calls a logger and metrics on a goroutine of its own. Between
// Start and Stop the component's calls go through it; before and after,
// they are made by their callers.
type Reporter struct {
	prefix string
	log    knx.Logger  // the application's, guarded
	met    knx.Metrics // the application's, guarded
	local  func() net.Addr
	idle   func()

	mu      sync.RWMutex // running and the sends on q
	running bool
	q       chan entry
	done    chan struct{}
	stop    chan struct{} // closed when Stop abandons the reporter

	dropped atomic.Uint64 // dropped since the last report of them
	total   atomic.Uint64 // dropped in all

	// amu orders the reporter's entering a call of the application with
	// Stop's abandoning it: a call is either abandoned by Stop (counted
	// in abandonedTotal) or not started.
	amu            sync.Mutex
	abandoned      atomic.Bool   // Stop stopped waiting
	inApp          atomic.Bool   // the reporter is in a call of the application
	abandonedTotal atomic.Uint64 // calls of the application Stop abandoned
}

// New returns a reporter of log and metrics, which the caller has
// guarded (guard.Logger, guard.Metrics); prefix starts its own entries
// ("server: "). local is the address OnDropped
// reports drops for (nil: none). idle, if not nil, is called on the
// reporter when its queue is empty and for each Flush.
func New(prefix string, log knx.Logger, met knx.Metrics, local func() net.Addr, idle func()) *Reporter {
	if local == nil {
		local = func() net.Addr { return nil }
	}
	return &Reporter{prefix: prefix, log: log, met: met, local: local, idle: idle}
}

// Logger returns the logger the component calls: one that hands its
// entries to the reporter, or log itself when it logs nothing.
func (r *Reporter) Logger() knx.Logger {
	if isNopLogger(r.log) {
		return r.log
	}
	return logger{r}
}

// Metrics returns the metrics the component calls: metrics that hand
// their calls to the reporter, or met itself when it collects nothing.
func (r *Reporter) Metrics() knx.Metrics {
	if guard.IsNop(r.met) {
		return r.met
	}
	return metrics{r}
}

func isNopLogger(l knx.Logger) bool { return l == nil || l == knx.NopLogger() }

// Start starts the reporter.
func (r *Reporter) Start() {
	r.mu.Lock()
	r.q, r.done, r.stop, r.running = make(chan entry, Queue), make(chan struct{}), make(chan struct{}), true
	r.mu.Unlock()
	go r.run()
}

// Flush has the reporter call the idle function; false when it does not
// run.
func (r *Reporter) Flush() bool { return r.send(entry{op: opFlush}) }

// send queues x and reports whether the reporter takes it; false when it
// does not run, and the caller makes the call itself.
func (r *Reporter) send(x entry) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.running {
		return false
	}
	select {
	case r.q <- x:
	default:
		// The reporter says how many when it gets to the end of the
		// queue.
		r.dropped.Add(1)
		r.total.Add(1)
	}
	return true
}

// Stop takes no more reports and makes those queued until deadline. Then
// it stops waiting: a call of the application in progress is abandoned
// (Abandoned) and the reports still queued are dropped (Dropped), without
// a call. Stop returns when the reporter ended, or at the deadline with
// only the abandoned call still running.
func (r *Reporter) Stop(deadline time.Time) {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	r.running = false
	close(r.q)
	r.mu.Unlock()
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-r.done:
	case <-t.C:
	}
	select {
	case <-r.done:
		// Ended, also when it ended at the deadline: nothing is abandoned.
		return
	default:
	}
	r.amu.Lock()
	r.abandoned.Store(true)
	if r.inApp.Load() {
		r.abandonedTotal.Add(1)
	}
	r.amu.Unlock()
	close(r.stop)
}

// enter marks the reporter as in a call of the application; false, and
// nothing marked, once Stop abandoned the reporter.
func (r *Reporter) enter() bool {
	r.amu.Lock()
	defer r.amu.Unlock()
	if r.abandoned.Load() {
		return false
	}
	r.inApp.Store(true)
	return true
}

// leave marks the end of the call that enter marked.
func (r *Reporter) leave() {
	r.amu.Lock()
	r.inApp.Store(false)
	r.amu.Unlock()
}

// Dropped returns how many reports were dropped: at a full queue, or
// queued when Stop stopped waiting.
func (r *Reporter) Dropped() uint64 { return r.total.Load() }

// Abandoned returns 1 while a call of the application that Stop stopped
// waiting for still runs, otherwise 0: a gauge.
func (r *Reporter) Abandoned() int {
	if r.abandoned.Load() && r.inApp.Load() {
		return 1
	}
	return 0
}

// AbandonedTotal returns how many calls of the application Stop stopped
// waiting for, returned or not (0 or 1): it never falls.
func (r *Reporter) AbandonedTotal() uint64 { return r.abandonedTotal.Load() }

// run makes the reports until the queue is closed. A logger or metrics
// method that ends the goroutine with runtime.Goexit ends this one only:
// a new goroutine goes on with the queue and logs the exit. A panic of the
// library itself is not contained.
func (r *Reporter) run() {
	returned := false
	defer func() {
		if returned {
			return
		}
		if p := recover(); p != nil {
			panic(p)
		}
		r.leave()
		fail := &guard.Failure{Name: "knx.Logger or knx.Metrics on a reporter", Value: guard.ErrGoexit, Stack: debug.Stack()}
		go func() {
			// A logger that fails here has nowhere else to report to.
			_, _ = guard.RunUntil("knx.Logger", r.stop, nil, func() { guard.Report(r.log, fail) })
			r.run()
		}()
	}()
	for x := range r.q {
		if !r.enter() {
			r.total.Add(1)
			continue
		}
		r.make(x)
		r.leave()
		if len(r.q) == 0 {
			r.flush()
		}
	}
	r.flush()
	returned = true
	close(r.done)
}

// flush reports the reports dropped since it last did, then calls idle;
// inApp is set while it calls the application. Once Stop abandoned the
// reporter it does nothing.
func (r *Reporter) flush() {
	if !r.enter() {
		return
	}
	defer r.leave()
	if n := r.dropped.Swap(0); n > 0 {
		r.log.Warnf(r.prefix+"%d reports to the logger, metrics or event hook dropped: they did not keep up", n)
		r.met.OnDropped(r.local(), "reports")
	}
	if r.idle != nil {
		r.idle()
	}
}

// make makes the call of x.
func (r *Reporter) make(x entry) {
	switch x.op {
	case opDebugf:
		r.log.Debugf(x.format, x.args...)
	case opInfof:
		r.log.Infof(x.format, x.args...)
	case opWarnf:
		r.log.Warnf(x.format, x.args...)
	case opErrorf:
		r.log.Errorf(x.format, x.args...)
	case opOnConnect:
		r.met.OnConnect(x.remote, x.channel)
	case opOnDisconnect:
		r.met.OnDisconnect(x.remote, x.channel, x.err)
	case opOnFrameSent:
		r.met.OnFrameSent(x.remote, x.service, x.size)
	case opOnFrameReceived:
		r.met.OnFrameReceived(x.remote, x.service, x.size)
	case opOnDecodeError:
		r.met.OnDecodeError(x.remote, x.err)
	case opOnRetransmit:
		r.met.OnRetransmit(x.remote, x.channel)
	case opOnDropped:
		r.met.OnDropped(x.remote, x.reason)
	case opFlush:
		if r.idle != nil {
			r.idle()
		}
	}
}

// logger hands the entries to the reporter.
type logger struct{ r *Reporter }

func (l logger) Debugf(f string, a ...any) {
	if !l.r.send(entry{op: opDebugf, format: f, args: a}) {
		l.r.log.Debugf(f, a...)
	}
}

func (l logger) Infof(f string, a ...any) {
	if !l.r.send(entry{op: opInfof, format: f, args: a}) {
		l.r.log.Infof(f, a...)
	}
}

func (l logger) Warnf(f string, a ...any) {
	if !l.r.send(entry{op: opWarnf, format: f, args: a}) {
		l.r.log.Warnf(f, a...)
	}
}

func (l logger) Errorf(f string, a ...any) {
	if !l.r.send(entry{op: opErrorf, format: f, args: a}) {
		l.r.log.Errorf(f, a...)
	}
}

// metrics hands the calls to the reporter.
type metrics struct{ r *Reporter }

func (m metrics) OnConnect(remote net.Addr, channel uint8) {
	if !m.r.send(entry{op: opOnConnect, remote: remote, channel: channel}) {
		m.r.met.OnConnect(remote, channel)
	}
}

func (m metrics) OnDisconnect(remote net.Addr, channel uint8, err error) {
	if !m.r.send(entry{op: opOnDisconnect, remote: remote, channel: channel, err: err}) {
		m.r.met.OnDisconnect(remote, channel, err)
	}
}

func (m metrics) OnFrameSent(remote net.Addr, service uint16, size int) {
	if !m.r.send(entry{op: opOnFrameSent, remote: remote, service: service, size: size}) {
		m.r.met.OnFrameSent(remote, service, size)
	}
}

func (m metrics) OnFrameReceived(remote net.Addr, service uint16, size int) {
	if !m.r.send(entry{op: opOnFrameReceived, remote: remote, service: service, size: size}) {
		m.r.met.OnFrameReceived(remote, service, size)
	}
}

func (m metrics) OnDecodeError(remote net.Addr, err error) {
	if !m.r.send(entry{op: opOnDecodeError, remote: remote, err: err}) {
		m.r.met.OnDecodeError(remote, err)
	}
}

func (m metrics) OnRetransmit(remote net.Addr, channel uint8) {
	if !m.r.send(entry{op: opOnRetransmit, remote: remote, channel: channel}) {
		m.r.met.OnRetransmit(remote, channel)
	}
}

func (m metrics) OnDropped(remote net.Addr, reason string) {
	if !m.r.send(entry{op: opOnDropped, remote: remote, reason: reason}) {
		m.r.met.OnDropped(remote, reason)
	}
}
