// SPDX-License-Identifier: MIT

// Package report calls the application's knx.Logger and knx.Metrics for
// a component of the library (a server, a tunnel, a routing link, a
// client) on goroutines of its own, the reporter's lanes, so that none of
// the component's goroutines (readers, timers, supervisors, senders) runs
// code of the application or waits for it.
//
// A reporter has two lanes, each a bounded queue with a goroutine of its
// own that makes the calls in the order the component made them:
//
//   - the ordinary lane: the log entries and the metrics of ordinary
//     traffic (OnFrameSent, OnFrameReceived, OnRetransmit);
//   - the security lane: the metrics that report security-relevant facts
//     (OnConnect, OnDisconnect, OnDecodeError, OnDropped): peers admitted
//     and closed, input that breaks framing, and frames refused or lost.
//
// Ordinary traffic cannot take the security lane's capacity, and a
// logger or metrics method that blocks on an ordinary call does not hold
// back the security lane (policy 1.11, OBS-R03). A report that finds its
// lane's queue full is dropped and counted for that lane (Dropped,
// SecurityDropped). Once a lane has caught up it announces its drops:
// the ordinary lane logs them at warning level and calls
// Metrics.OnDropped with the reason "reports"; the security lane calls
// Metrics.OnDropped with the reason "security_reports" and queues the
// warning on the ordinary lane. The logger is only called on the ordinary
// lane; the metrics methods are called on both, each lane's in order.
package report

import (
	"context"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/guard"
)

// Queue bounds the reports waiting on the ordinary lane of a reporter.
const Queue = 1024

// SecurityQueue bounds the reports waiting on the security lane of a
// reporter.
const SecurityQueue = 256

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

// security reports whether a call goes on the security lane.
func (o op) security() bool {
	switch o {
	case opOnConnect, opOnDisconnect, opOnDecodeError, opOnDropped:
		return true
	case opDebugf, opInfof, opWarnf, opErrorf, opOnFrameSent, opOnFrameReceived, opOnRetransmit, opFlush:
		return false
	}
	return false
}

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

// Reporter calls a logger and metrics on goroutines of its own. Between
// Start and Stop the component's calls go through it; before and after,
// they are made by their callers.
type Reporter struct {
	prefix string
	log    knx.Logger  // the application's, guarded
	met    knx.Metrics // the application's, guarded
	local  func() net.Addr
	idle   func()

	mu      sync.RWMutex // running and the sends on the lanes' queues
	running bool
	ord     *lane
	sec     *lane // nil when the metrics collect nothing
}

// lane is one queue of a reporter and the goroutine that makes its calls.
type lane struct {
	r     *Reporter
	name  string
	size  int
	flush func() // announces the drops; runs on the lane
	q     chan entry
	done  chan struct{}
	stop  chan struct{} // closed when Stop abandons the lane

	dropped atomic.Uint64 // dropped since the last announcement
	total   atomic.Uint64 // dropped in all

	// amu orders the lane's entering a call of the application with
	// Stop's abandoning it: a call is either abandoned by Stop (counted
	// in abandonedTotal) or not started.
	amu            sync.Mutex
	abandoned      atomic.Bool   // Stop stopped waiting
	inApp          atomic.Bool   // the lane is in a call of the application
	abandonedTotal atomic.Uint64 // calls of the application Stop abandoned
}

// New returns a reporter of log and metrics, which the caller has
// guarded (guard.Logger, guard.Metrics); prefix starts its own entries
// ("server: "). local is the address OnDropped
// reports drops for (nil: none). idle, if not nil, is called on the
// ordinary lane when its queue is empty and for each Flush.
func New(prefix string, log knx.Logger, met knx.Metrics, local func() net.Addr, idle func()) *Reporter {
	if local == nil {
		local = func() net.Addr { return nil }
	}
	r := &Reporter{prefix: prefix, log: log, met: met, local: local, idle: idle}
	r.ord = &lane{r: r, name: "ordinary", size: Queue, flush: r.flushOrdinary}
	if !guard.IsNop(met) {
		r.sec = &lane{r: r, name: "security", size: SecurityQueue, flush: r.flushSecurity}
	}
	return r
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

// lanes returns the reporter's lanes.
func (r *Reporter) lanes() []*lane {
	if r.sec == nil {
		return []*lane{r.ord}
	}
	return []*lane{r.ord, r.sec}
}

// Start starts the reporter's lanes.
func (r *Reporter) Start() {
	r.mu.Lock()
	for _, l := range r.lanes() {
		l.q, l.done, l.stop = make(chan entry, l.size), make(chan struct{}), make(chan struct{})
	}
	r.running = true
	r.mu.Unlock()
	for _, l := range r.lanes() {
		go l.run()
	}
}

// Flush has the ordinary lane call the idle function; false when the
// reporter does not run.
func (r *Reporter) Flush() bool { return r.send(entry{op: opFlush}) }

// send queues x on its lane and reports whether the reporter takes it;
// false when it does not run, and the caller makes the call itself.
func (r *Reporter) send(x entry) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.running {
		return false
	}
	l := r.ord
	if x.op.security() && r.sec != nil {
		l = r.sec
	}
	select {
	case l.q <- x:
	default:
		// The lane says how many when it gets to the end of its queue.
		l.dropped.Add(1)
		l.total.Add(1)
	}
	return true
}

// Stop takes no more reports and makes those queued until deadline, on
// every lane. Then it stops waiting: a call of the application in
// progress is abandoned (Abandoned) and the reports still queued are
// dropped (Dropped, SecurityDropped), without a call. Stop returns when
// the lanes ended, or at the deadline with only the abandoned calls still
// running.
func (r *Reporter) Stop(deadline time.Time) {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	r.running = false
	for _, l := range r.lanes() {
		close(l.q)
	}
	r.mu.Unlock()
	// One deadline for all lanes: its Done stays closed once it passed,
	// so a lane waited for after it does not wait again.
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	for _, l := range r.lanes() {
		select {
		case <-l.done:
		case <-ctx.Done():
		}
	}
	for _, l := range r.lanes() {
		l.abandon()
	}
}

// abandon stops waiting for a lane that has not ended.
func (l *lane) abandon() {
	select {
	case <-l.done:
		// Ended, also when it ended at the deadline: nothing is abandoned.
		return
	default:
	}
	l.amu.Lock()
	l.abandoned.Store(true)
	if l.inApp.Load() {
		l.abandonedTotal.Add(1)
	}
	l.amu.Unlock()
	close(l.stop)
}

// enter marks the lane as in a call of the application; false, and
// nothing marked, once Stop abandoned the lane.
func (l *lane) enter() bool {
	l.amu.Lock()
	defer l.amu.Unlock()
	if l.abandoned.Load() {
		return false
	}
	l.inApp.Store(true)
	return true
}

// leave marks the end of the call that enter marked.
func (l *lane) leave() {
	l.amu.Lock()
	l.inApp.Store(false)
	l.amu.Unlock()
}

// Dropped returns how many reports of the ordinary lane (log entries and
// the metrics of ordinary traffic) were dropped: at a full queue, or
// queued when Stop stopped waiting.
func (r *Reporter) Dropped() uint64 { return r.ord.total.Load() }

// SecurityDropped returns how many reports of the security lane
// (OnConnect, OnDisconnect, OnDecodeError, OnDropped) were dropped: at a
// full queue, or queued when Stop stopped waiting.
func (r *Reporter) SecurityDropped() uint64 {
	if r.sec == nil {
		return 0
	}
	return r.sec.total.Load()
}

// Abandoned returns how many calls of the application that Stop stopped
// waiting for still run, at most one per lane: a gauge.
func (r *Reporter) Abandoned() int {
	n := 0
	for _, l := range r.lanes() {
		if l.abandoned.Load() && l.inApp.Load() {
			n++
		}
	}
	return n
}

// AbandonedTotal returns how many calls of the application Stop stopped
// waiting for, returned or not (at most one per lane): it never falls.
func (r *Reporter) AbandonedTotal() uint64 {
	var n uint64
	for _, l := range r.lanes() {
		n += l.abandonedTotal.Load()
	}
	return n
}

// run makes the lane's reports until its queue is closed. A logger or
// metrics method that ends the goroutine with runtime.Goexit ends this
// one only: a new goroutine goes on with the queue and logs the exit. A
// panic of the library itself is not contained.
func (l *lane) run() {
	returned := false
	defer func() {
		if returned {
			return
		}
		if p := recover(); p != nil {
			panic(p)
		}
		l.leave()
		fail := &guard.Failure{Name: "knx.Logger or knx.Metrics on a reporter", Value: guard.ErrGoexit, Stack: debug.Stack()}
		go func() {
			// A logger that fails here has nowhere else to report to.
			_, _ = guard.RunUntil("knx.Logger", l.stop, nil, func() { guard.Report(l.r.log, fail) })
			l.run()
		}()
	}()
	for x := range l.q {
		if !l.enter() {
			l.total.Add(1)
			continue
		}
		l.r.make(x)
		l.leave()
		if len(l.q) == 0 {
			l.catchUp()
		}
	}
	l.catchUp()
	returned = true
	close(l.done)
}

// catchUp runs the lane's flush; inApp is set while it calls the
// application. Once Stop abandoned the lane it does nothing.
func (l *lane) catchUp() {
	if !l.enter() {
		return
	}
	defer l.leave()
	l.flush()
}

// flushOrdinary reports the ordinary lane's drops since it last did, then
// calls idle. It runs on the ordinary lane.
func (r *Reporter) flushOrdinary() {
	if n := r.ord.dropped.Swap(0); n > 0 {
		r.log.Warnf(r.prefix+"%d reports to the logger, metrics or event hook dropped: they did not keep up", n)
		r.met.OnDropped(r.local(), "reports")
	}
	if r.idle != nil {
		r.idle()
	}
}

// flushSecurity reports the security lane's drops since it last did: to
// the metrics on the security lane, and to the logger through the
// ordinary lane, which is the only one that calls the logger. It runs on
// the security lane.
func (r *Reporter) flushSecurity() {
	n := r.sec.dropped.Swap(0)
	if n == 0 {
		return
	}
	r.met.OnDropped(r.local(), "security_reports")
	if !isNopLogger(r.log) {
		r.send(entry{op: opWarnf, format: r.prefix + "%d security reports to the metrics dropped: they did not keep up", args: []any{n}})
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
