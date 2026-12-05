// SPDX-License-Identifier: MIT

package guard

import (
	"sync"
	"sync/atomic"
	"time"
)

// Delivery calls application code with values, one after another and in
// their order, on a goroutine of its own behind a queue of a fixed size,
// so that the goroutine that has the value (a reader, a supervisor) does
// not wait for it. A value that finds the queue full is dropped and
// counted, and the next value queued says how many were lost before
// it. Each call runs through RunUntil: a panic or runtime.Goexit in it is
// contained and given to the failure function.
type Delivery[T any] struct {
	name   string
	call   func(v T, lostBefore uint64)
	failed func(*Failure)
	size   int

	mu      sync.RWMutex // running and the sends on q
	running bool
	q       chan item[T]
	done    chan struct{} // closed when the goroutine ended
	abandon chan struct{} // closed when Stop stops waiting

	calls   Calls
	lost    atomic.Uint64 // dropped since the last value queued
	dropped atomic.Uint64 // dropped in all, at the queue or by Stop
}

// item is a queued value and the values dropped before it.
type item[T any] struct {
	v    T
	lost uint64
}

// NewDelivery returns a Delivery of size values that calls call (named
// name) with each, and failed with a call that did not return normally.
func NewDelivery[T any](name string, size int, call func(v T, lostBefore uint64), failed func(*Failure)) *Delivery[T] {
	return &Delivery[T]{name: name, call: call, failed: failed, size: size}
}

// Start starts the goroutine.
func (d *Delivery[T]) Start() {
	d.mu.Lock()
	d.q, d.done, d.abandon, d.running = make(chan item[T], d.size), make(chan struct{}), make(chan struct{}), true
	d.mu.Unlock()
	go d.run()
}

// Send queues v and reports whether the Delivery runs; when it does not
// (before Start, after Stop) v is not taken. A full queue drops v and
// counts it.
func (d *Delivery[T]) Send(v T) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.running {
		return false
	}
	x := item[T]{v: v, lost: d.lost.Load()}
	select {
	case d.q <- x:
		// x carries the losses before it; those since stay counted.
		d.lost.Add(^(x.lost - 1))
	default:
		d.lost.Add(1)
		d.dropped.Add(1)
	}
	return true
}

// Stop takes no more values and delivers those queued until deadline.
// Then it stops waiting: a call in progress is abandoned (Abandoned) and
// the values still queued are dropped (Dropped). Stop returns when the
// goroutine ended, or at the deadline with only the abandoned call still
// running; no goroutine of the Delivery's own is left either way.
func (d *Delivery[T]) Stop(deadline time.Time) {
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return
	}
	d.running = false
	close(d.q)
	d.mu.Unlock()
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-d.done:
		return
	case <-t.C:
	}
	close(d.abandon)
	<-d.done
}

// Dropped returns how many values were dropped: at a full queue, or
// queued when Stop stopped waiting.
func (d *Delivery[T]) Dropped() uint64 { return d.dropped.Load() }

// Running returns how many calls are in progress (0 or 1, and 1 more for
// each abandoned call that still runs).
func (d *Delivery[T]) Running() int { return d.calls.Running() }

// Abandoned returns how many calls Stop stopped waiting for and still
// run (0 or 1).
func (d *Delivery[T]) Abandoned() int { return d.calls.Abandoned() }

// AbandonedTotal returns how many calls Stop stopped waiting for in all,
// returned or not.
func (d *Delivery[T]) AbandonedTotal() uint64 { return d.calls.AbandonedTotal() }

func (d *Delivery[T]) run() {
	defer close(d.done)
	for x := range d.q {
		select {
		case <-d.abandon:
			d.dropped.Add(1)
			continue
		default:
		}
		fail, abandoned := RunUntil(d.name, d.abandon, &d.calls, func() { d.call(x.v, x.lost) })
		if abandoned {
			continue
		}
		if fail != nil && d.failed != nil {
			d.failed(fail)
		}
	}
}
