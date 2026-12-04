// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/guard"
)

// reportQueue bounds the reports waiting for the reporter: log entries,
// metrics calls and events. When it is full, a report is dropped and
// counted.
const reportQueue = 1024

// reportOp says what a report calls.
type reportOp uint8

const (
	opDebugf reportOp = iota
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
	opEvent
	opFlush // report the routing indications discarded meanwhile
)

// report is a call of the application's logger, metrics or event hook
// that the reporter makes.
type report struct {
	op      reportOp
	format  string
	args    []any
	remote  net.Addr
	channel uint8
	service uint16
	size    int
	err     error
	reason  string
	event   *Event
}

// reporter calls the application's knx.Logger, knx.Metrics and
// WithEvents hook for the server, on a goroutine of its own and in the
// order of the reports, so that none of the server's readers waits for
// them: the UDP read loop, which serves every UDP client, calls no code of
// the application. Between Start and the end of Close the server reports
// through it; before and after, as the reports come.
type reporter struct {
	log    knx.Logger  // the application's, guarded
	met    knx.Metrics // the application's, guarded
	events func(Event)
	local  func() net.Addr // the server's address, for the drops it reports

	mu      sync.RWMutex // running and the sends on q
	running bool
	q       chan report
	done    chan struct{}

	dropped   atomic.Uint64 // reports dropped since the last report of them
	discarded atomic.Uint64 // routing indications discarded at their share
	// lastDiscard is when the reporter last logged discarded indications
	// (its goroutine only); later is set while a flush waits for the
	// next second.
	lastDiscard time.Time
	later       atomic.Bool
}

// send queues r and reports whether the reporter takes it; false when it
// does not run, and the caller makes the call itself.
func (r *reporter) send(x report) bool {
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
	}
	return true
}

// start starts the reporter; s.wg does not count it, so that Close can
// stop it after the server's goroutines, whose reports it still makes.
func (r *reporter) start() {
	r.mu.Lock()
	r.q, r.done, r.running = make(chan report, reportQueue), make(chan struct{}), true
	r.mu.Unlock()
	go r.run()
}

// stop makes the reports queued and returns; the reports after it are
// made by their callers.
func (r *reporter) stop() {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	r.running = false
	close(r.q)
	r.mu.Unlock()
	<-r.done
}

// run makes the reports until the queue is closed. A logger or metrics
// method or an event hook that ends the goroutine with runtime.Goexit
// ends this one only: a new goroutine goes on with the queue and logs the
// exit. A panic of the library itself is not contained.
func (r *reporter) run() {
	returned := false
	defer func() {
		if returned {
			return
		}
		if p := recover(); p != nil {
			panic(p)
		}
		fail := &guard.Failure{Name: "knx.Logger or knx.Metrics on the server's reporter", Value: guard.ErrGoexit, Stack: debug.Stack()}
		go func() {
			// A logger that fails here has nowhere else to report to.
			_ = guard.Run("knx.Logger", func() { guard.Report(r.log, fail) })
			r.run()
		}()
	}()
	for x := range r.q {
		r.make(x)
		if len(r.q) == 0 {
			r.flush()
		}
	}
	r.flush()
	returned = true
	close(r.done)
}

// flush reports the reports dropped and the routing indications
// discarded since it last did.
func (r *reporter) flush() {
	if n := r.dropped.Swap(0); n > 0 {
		r.log.Warnf("server: %d reports to the logger, metrics or event hook dropped: they did not keep up", n)
		r.met.OnDropped(r.local(), "reports")
	}
	if r.discarded.Load() == 0 {
		return
	}
	// At most one entry a second: a source that floods is not logged per
	// indication.
	if wait := discardLogInterval - time.Since(r.lastDiscard); wait > 0 {
		if r.later.CompareAndSwap(false, true) {
			time.AfterFunc(wait, func() {
				r.later.Store(false)
				r.send(report{op: opFlush})
			})
		}
		return
	}
	r.lastDiscard = time.Now()
	r.log.Warnf("server: %d routing indications discarded: their sources' decisions were in progress", r.discarded.Swap(0))
}

// discardLogInterval is the least time between two log entries about
// discarded routing indications.
const discardLogInterval = time.Second

// make makes the call of x.
func (r *reporter) make(x report) {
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
	case opEvent:
		r.event(*x.event)
	case opFlush:
		r.flush()
	}
}

// event calls the event hook with e: one that does not return normally is
// logged and the server goes on.
func (r *reporter) event(e Event) {
	f := r.events
	guard.Report(r.log, guard.Run("server.WithEvents", func() { f(e) }))
}

// reportLogger is the server's knx.Logger: it hands the entries to the
// reporter.
type reportLogger struct{ r *reporter }

func (l reportLogger) Debugf(f string, a ...any) {
	if !l.r.send(report{op: opDebugf, format: f, args: a}) {
		l.r.log.Debugf(f, a...)
	}
}

func (l reportLogger) Infof(f string, a ...any) {
	if !l.r.send(report{op: opInfof, format: f, args: a}) {
		l.r.log.Infof(f, a...)
	}
}

func (l reportLogger) Warnf(f string, a ...any) {
	if !l.r.send(report{op: opWarnf, format: f, args: a}) {
		l.r.log.Warnf(f, a...)
	}
}

func (l reportLogger) Errorf(f string, a ...any) {
	if !l.r.send(report{op: opErrorf, format: f, args: a}) {
		l.r.log.Errorf(f, a...)
	}
}

// reportMetrics is the server's knx.Metrics: it hands the calls to the
// reporter.
type reportMetrics struct{ r *reporter }

func (m reportMetrics) OnConnect(remote net.Addr, channel uint8) {
	if !m.r.send(report{op: opOnConnect, remote: remote, channel: channel}) {
		m.r.met.OnConnect(remote, channel)
	}
}

func (m reportMetrics) OnDisconnect(remote net.Addr, channel uint8, err error) {
	if !m.r.send(report{op: opOnDisconnect, remote: remote, channel: channel, err: err}) {
		m.r.met.OnDisconnect(remote, channel, err)
	}
}

func (m reportMetrics) OnFrameSent(remote net.Addr, service uint16, size int) {
	if !m.r.send(report{op: opOnFrameSent, remote: remote, service: service, size: size}) {
		m.r.met.OnFrameSent(remote, service, size)
	}
}

func (m reportMetrics) OnFrameReceived(remote net.Addr, service uint16, size int) {
	if !m.r.send(report{op: opOnFrameReceived, remote: remote, service: service, size: size}) {
		m.r.met.OnFrameReceived(remote, service, size)
	}
}

func (m reportMetrics) OnDecodeError(remote net.Addr, err error) {
	if !m.r.send(report{op: opOnDecodeError, remote: remote, err: err}) {
		m.r.met.OnDecodeError(remote, err)
	}
}

func (m reportMetrics) OnRetransmit(remote net.Addr, channel uint8) {
	if !m.r.send(report{op: opOnRetransmit, remote: remote, channel: channel}) {
		m.r.met.OnRetransmit(remote, channel)
	}
}

func (m reportMetrics) OnDropped(remote net.Addr, reason string) {
	if !m.r.send(report{op: opOnDropped, remote: remote, reason: reason}) {
		m.r.met.OnDropped(remote, reason)
	}
}
