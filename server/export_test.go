// SPDX-License-Identifier: MIT

package server

import "time"

// TimerSynchronized is closed when the timer synchronisation of secure
// routing has ended: its window has passed, or the server closed.
func (s *Server) TimerSynchronized() <-chan struct{} { return s.rsynced }

// SetFlowClock replaces the clock of the routing flow control and gives
// the pause no random extension.
func (s *Server) SetFlowClock(now func() time.Time) {
	s.flow.SetClock(now, func(time.Duration) time.Duration { return 0 })
}

// BusyCount returns the busy counter of the routing flow control.
func (s *Server) BusyCount() int { return s.flow.Counter() }

// ClosingCh is closed when Close has begun to stop the workers.
func (s *Server) ClosingCh() <-chan struct{} { return s.closing }

// SetConnectDecisionTimeout sets the deadline of the connect decisions of
// the servers made after it, until the test ends.
func SetConnectDecisionTimeout(t interface{ Cleanup(func()) }, d time.Duration) {
	old := connectDecisionTimeout
	connectDecisionTimeout = d
	t.Cleanup(func() { connectDecisionTimeout = old })
}

// MaxConnectDecisions is the number of connect decisions over UDP that run
// at the same time.
const MaxConnectDecisions = maxConnectDecisions

// SetTelegramDecisionTimeout sets the deadline of the telegram decisions
// of the servers made after it, until the test ends.
func SetTelegramDecisionTimeout(t interface{ Cleanup(func()) }, d time.Duration) {
	old := telegramDecisionTimeout
	telegramDecisionTimeout = d
	t.Cleanup(func() { telegramDecisionTimeout = old })
}

// LaneWaiting is the number of telegrams that wait on a lane for the one
// it decides.
const LaneWaiting = laneWaiting
