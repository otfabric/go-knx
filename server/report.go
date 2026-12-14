// SPDX-License-Identifier: MIT

package server

import (
	"time"

	"github.com/otfabric/go-knx/internal/guard"
)

// eventQueue bounds the events waiting for the event hook. Events have a
// queue of their own: the log entries and metrics calls of a peer's
// datagrams, which the reporter makes, never take their place. When it is
// full, an event is dropped and counted, and the next event delivered
// says how many were lost before it (Event.LostBefore).
const eventQueue = 1024

// discardLogInterval is the least time between two log entries about
// discarded routing indications.
const discardLogInterval = time.Second

// Stats is the server's accounting of the application code it calls
// through its reporter and event delivery, and of what Close abandoned.
// It is read without calling the application.
type Stats struct {
	// ReportsDropped counts the log entries and the metrics calls of
	// ordinary traffic (OnFrameSent, OnFrameReceived, OnRetransmit) that
	// were dropped: the reporter's queue of 1024 was full, or Close
	// stopped waiting for them.
	ReportsDropped uint64
	// SecurityReportsDropped counts the metrics calls that report
	// security-relevant facts (OnConnect, OnDisconnect, OnDecodeError,
	// OnDropped) and were dropped: their own queue of 256, apart from the
	// one of ReportsDropped, was full, or Close stopped waiting for them.
	// Ordinary log entries and metrics never take their place.
	SecurityReportsDropped uint64
	// EventsDropped counts the events that were not delivered to the
	// event hook: its queue was full, or Close stopped waiting for them.
	// A loss at a full queue is also announced by the next event
	// delivered (Event.LostBefore).
	EventsDropped uint64
	// Abandoned counts the calls of application code (a decision, a tap,
	// a device's handler, the logger, the metrics, the event hook) that
	// Close stopped waiting for and that have not returned yet. They end
	// on their own goroutines; what they return changes nothing.
	Abandoned int
	// AbandonedTotal counts the calls of application code that Close
	// stopped waiting for, returned or not: unlike Abandoned, a gauge
	// that falls as the calls return, it never falls.
	AbandonedTotal uint64
}

// Stats returns the server's Stats.
func (s *Server) Stats() Stats {
	return Stats{
		ReportsDropped:         s.rep.Dropped(),
		SecurityReportsDropped: s.rep.SecurityDropped(),
		EventsDropped:          s.events.Dropped(),
		Abandoned:              s.calls.Abandoned() + s.rep.Abandoned() + s.events.Abandoned(),
		AbandonedTotal:         s.calls.AbandonedTotal() + s.rep.AbandonedTotal() + s.events.AbandonedTotal(),
	}
}

// flushDiscards logs the routing indications discarded since it last
// did, at most once a second: a source that floods is not logged per
// indication. It runs on the reporter.
func (s *Server) flushDiscards() {
	if s.discarded.Load() == 0 {
		return
	}
	if wait := discardLogInterval - time.Since(s.lastDiscard); wait > 0 {
		if s.later.CompareAndSwap(false, true) {
			time.AfterFunc(wait, func() {
				s.later.Store(false)
				s.rep.Flush()
			})
		}
		return
	}
	s.lastDiscard = time.Now()
	s.applog.Warnf("server: %d routing indications discarded: their sources' decisions were in progress", s.discarded.Swap(0))
}

// event calls the event hook with e: one that does not return normally is
// logged and the server goes on.
func (s *Server) event(e Event) {
	f := s.o.events
	guard.Report(s.o.logger, guard.Run("server.WithEvents", func() { f(e) }))
}

// stopReporting stops the event delivery until events and then the
// reporter, which makes the event delivery's log entries, until deadline.
func (s *Server) stopReporting(events, deadline time.Time) {
	s.events.Stop(events)
	s.rep.Stop(deadline)
}
