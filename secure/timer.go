// SPDX-License-Identifier: MIT

package secure

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"

	"github.com/otfabric/go-knx/knxnetip"
)

// Delays of the timer synchronisation of secure routing. They follow
// xknx's reading of KNX IP Secure 3/8/9 §2.2.2.3: a time keeper sends a
// periodic TIMER_NOTIFY every 10 s, followers wait a little longer before
// they take over, and an update notify answers an outdated timer value.
const (
	minDelayKeeperPeriodic = 10 * time.Second
	minDelayKeeperUpdate   = 100 * time.Millisecond
	syncLatencyPercent     = 10
)

// maxSeenWrappers bounds the wrappers a RoutingTimer remembers to refuse
// repeats within the latency tolerance. When that many are still inside
// the tolerance, further wrappers are refused until older ones expire.
const maxSeenWrappers = 4096

// DefaultLatency is the latency tolerance of secure routing when the
// keyring gives none.
const DefaultLatency = time.Second

// RoutingTimer is the synchronised timer of secure routing: the sequence
// information of every multicast SECURE_WRAPPER. It sends TIMER_NOTIFY
// frames through the send function, as time keeper or follower.
type RoutingTimer struct {
	key     Key
	serial  [6]byte
	latency time.Duration
	syncTol time.Duration
	send    func(*knxnetip.TimerNotify)
	start   time.Time

	mu             sync.Mutex
	offset         int64 // timer value minus local milliseconds
	timekeeper     bool
	schedUpdate    bool
	authenticated  bool
	expect         *expectedNotify
	t              *time.Timer
	gen            uint64
	stopped        bool
	sending        int           // notifies being sent from the notify timer
	idle           chan struct{} // closed when sending drops to 0 while Stop waits
	abandoned      bool          // Stop stopped waiting for a notify being sent
	abandonedTotal uint64        // notifies Stop stopped waiting for, in all
	lastTx         uint64        // last value returned by Next
	txSeen         bool
	seen           map[seenWrapper]struct{}
}

// expectedNotify is the synchronisation in progress: the message tag of
// its TIMER_NOTIFY and whether a matching answer arrived.
type expectedNotify struct {
	tag      uint16
	answered bool
}

// seenWrapper identifies an accepted SECURE_WRAPPER: its sender, message
// tag, timer value and MAC (the MAC binds the frame, so only an exact
// repeat of the wrapper matches).
type seenWrapper struct {
	serial [6]byte
	tag    uint16
	timer  uint64
	mac    [16]byte
}

// NewRoutingTimer returns a timer for the backbone key. serial is the
// KNX serial number of this router; latency is the latency tolerance of
// the backbone (keyring attribute Latency), 0 for DefaultLatency.
func NewRoutingTimer(key Key, serial [6]byte, latency time.Duration, send func(*knxnetip.TimerNotify)) *RoutingTimer {
	if latency <= 0 {
		latency = DefaultLatency
	}
	return &RoutingTimer{key: key, serial: serial, latency: latency, syncTol: latency * syncLatencyPercent / 100, send: send, start: time.Now(),
		seen: make(map[seenWrapper]struct{})}
}

func (r *RoutingTimer) localMS() int64 { return time.Since(r.start).Milliseconds() }

// value returns the timer value; r.mu must be held.
func (r *RoutingTimer) value() uint64 { return timerUint(r.localMS() + r.offset) }

// timerUint returns v as a 48-bit timer value. It saturates at
// MaxSequence instead of wrapping: a wrapped timer would go back to
// values peers have seen and refuse.
func timerUint(v int64) uint64 {
	if v < 0 {
		return 0
	}
	if v > MaxSequence {
		return MaxSequence
	}
	return uint64(v)
}

// timerInt returns a 48-bit timer value as int64, exact below 2^48.
func timerInt(v uint64) int64 {
	if v > MaxSequence {
		return MaxSequence
	}
	return int64(v)
}

// randomTag returns a message tag from crypto/rand: the tag of a
// synchronisation TIMER_NOTIFY is the challenge the time keeper's answer
// must echo, so it must not be predictable.
func randomTag() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read does not fail (Go 1.24+)
	return binary.BigEndian.Uint16(b[:])
}

// jitter returns a uniformly random duration in [0, span) from
// crypto/rand (0 for span <= 0).
func jitter(span time.Duration) time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read does not fail (Go 1.24+)
	f := float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
	return time.Duration(f * float64(max(span, 0)))
}

func (r *RoutingTimer) delays(update bool) (lo, hi time.Duration) {
	keeperPeriodicMax := minDelayKeeperPeriodic + 3*r.syncTol
	keeperUpdateMax := minDelayKeeperUpdate + r.syncTol
	switch {
	case update && r.timekeeper:
		return minDelayKeeperUpdate, keeperUpdateMax
	case update:
		lo = keeperUpdateMax + r.syncTol
		return lo, lo + 10*r.syncTol
	case r.timekeeper:
		return minDelayKeeperPeriodic, keeperPeriodicMax
	default:
		lo = keeperPeriodicMax + r.syncTol
		return lo, lo + 10*r.syncTol
	}
}

// syncWindow returns how long Synchronize collects answers: the latest
// update notify of a follower plus twice the latency tolerance; r.mu must
// be held.
func (r *RoutingTimer) syncWindow() time.Duration {
	_, hi := r.delays(true)
	return hi + 2*r.latency
}

// Synchronize sends a TIMER_NOTIFY and collects the answers for the
// whole synchronisation window (about 3.3 s at DefaultLatency); without
// an answer this router becomes the time keeper. An answer only raises
// the timer, so the newest answer wins and a stale one cannot set it
// back. Frames are accepted only after it returns.
//
// The window is not shortened: when ctx ends before the window has
// passed, Synchronize returns with the timer unsynchronised. Authenticated
// then reports false, Accept refuses every frame, the router does not
// become time keeper and no periodic notify is scheduled. An answer
// received until then has still raised the timer, and a later
// Synchronize starts a new window.
func (r *RoutingTimer) Synchronize(ctx context.Context) {
	e := &expectedNotify{tag: randomTag()}
	r.mu.Lock()
	r.expect = e
	v := r.value()
	window := r.syncWindow()
	r.mu.Unlock()
	r.send(NewTimerNotify(r.key, v, r.serial, e.tag))
	t := time.NewTimer(window)
	defer t.Stop()
	whole := false
	select {
	case <-t.C:
		whole = true
	case <-ctx.Done():
		// A window that has passed counts, whatever became of ctx since.
		select {
		case <-t.C:
			whole = true
		default:
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expect = nil
	if !whole {
		return
	}
	if !e.answered {
		r.timekeeper = true
	}
	r.authenticated = true
	r.reschedule(nil)
}

// Authenticated reports whether the timer is synchronised.
func (r *RoutingTimer) Authenticated() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.authenticated
}

// TimeKeeper reports whether this router is the time keeper.
func (r *RoutingTimer) TimeKeeper() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.timekeeper
}

// Next returns the timer value for an outgoing SECURE_WRAPPER. Values
// strictly increase (until the timer saturates at MaxSequence): two
// wrappers sent in the same millisecond get different values.
func (r *RoutingTimer) Next() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.schedUpdate {
		r.reschedule(nil)
	}
	v := r.value()
	if r.txSeen && v <= r.lastTx && r.lastTx < MaxSequence {
		r.offset += int64(r.lastTx + 1 - v)
		v = r.lastTx + 1
	}
	r.lastTx, r.txSeen = v, true
	return v
}

// Accept checks the timer value of a received SECURE_WRAPPER (already
// authenticated): a newer value advances the timer, a value older than
// the latency tolerance is refused and answered by an update notify. A
// repeat of a wrapper already accepted is refused, as is every wrapper
// before Synchronize returns. At most maxSeenWrappers wrappers inside
// the latency tolerance are remembered; beyond that wrappers are refused
// until older ones leave the tolerance.
func (r *RoutingTimer) Accept(w *knxnetip.SecureWrapper) bool {
	recvU := Uint48(w.Sequence)
	recv := timerInt(recvU)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.authenticated {
		return false
	}
	local := timerInt(r.value())
	if recv <= local-r.latency.Milliseconds() {
		if !r.schedUpdate {
			r.reschedule(&update{tag: w.MessageTag, serial: w.Serial})
		}
		return false
	}
	k := seenWrapper{serial: w.Serial, tag: w.MessageTag, timer: recvU, mac: w.MAC}
	if _, dup := r.seen[k]; dup {
		return false
	}
	if len(r.seen) >= maxSeenWrappers {
		r.expireSeen(local)
		if len(r.seen) >= maxSeenWrappers {
			return false
		}
	}
	r.seen[k] = struct{}{}
	switch {
	case recv > local:
		r.offset += recv - local
		if !r.schedUpdate {
			r.reschedule(nil)
		}
	case recv > local-r.syncTol.Milliseconds():
		if !r.schedUpdate {
			r.reschedule(nil)
		}
	}
	return true
}

// expireSeen forgets the wrappers outside the latency tolerance of the
// timer value local, which the timer check refuses anyway; r.mu must be
// held.
func (r *RoutingTimer) expireSeen(local int64) {
	limit := local - r.latency.Milliseconds()
	for k := range r.seen {
		if timerInt(k.timer) <= limit {
			delete(r.seen, k)
		}
	}
}

// HandleNotify processes a received TIMER_NOTIFY. It returns false when
// the MAC is wrong.
func (r *RoutingTimer) HandleNotify(m *knxnetip.TimerNotify) bool {
	if VerifyTimerNotify(r.key, m) != nil {
		return false
	}
	recv := timerInt(Uint48(m.Timer))
	r.mu.Lock()
	defer r.mu.Unlock()
	local := timerInt(r.value())
	if e := r.expect; e != nil && m.Serial == r.serial && m.MessageTag == e.tag {
		// An answer to the synchronisation: it only raises the timer, and
		// Synchronize decides when the window closes.
		e.answered = true
		if recv > local {
			r.offset += recv - local
		}
		return true
	}
	switch {
	case recv > local:
		r.offset += recv - local
		r.timekeeper = false
		r.reschedule(nil)
	case recv > local-r.syncTol.Milliseconds():
		r.timekeeper = false
		r.reschedule(nil)
	case recv > local-r.latency.Milliseconds():
	default:
		if !r.schedUpdate {
			r.reschedule(&update{tag: m.MessageTag, serial: m.Serial})
		}
	}
	return true
}

type update struct {
	tag    uint16
	serial [6]byte
}

// reschedule (re)starts the notify timer; r.mu must be held.
func (r *RoutingTimer) reschedule(u *update) {
	if r.stopped {
		return
	}
	if r.t != nil {
		r.t.Stop()
	}
	r.schedUpdate = u != nil
	lo, hi := r.delays(u != nil)
	d := lo + jitter(hi-lo)
	r.gen++
	gen := r.gen
	r.t = time.AfterFunc(d, func() { r.expired(gen, u) })
}

func (r *RoutingTimer) expired(gen uint64, u *update) {
	r.mu.Lock()
	if r.stopped || gen != r.gen {
		r.mu.Unlock()
		return
	}
	serial, tag := r.serial, randomTag()
	if u != nil {
		serial, tag = u.serial, u.tag
	}
	m := NewTimerNotify(r.key, r.value(), serial, tag)
	r.timekeeper = true
	r.reschedule(nil)
	// Counted while r.mu is held and the timer is not stopped, so Stop
	// waits for this notify or finds none.
	r.sending++
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		if r.sending--; r.sending == 0 && r.idle != nil {
			close(r.idle)
			r.idle = nil
		}
		r.mu.Unlock()
	}()
	r.send(m)
}

// StopWait bounds how long Stop waits for a notify being sent.
const StopWait = time.Second

// Stop stops the notify timer and waits for a notify the timer is
// sending, at most StopWait: once it returns, the timer does not call the
// send function again. A send function that has not returned by then is
// abandoned (Abandoned); a send function that calls Stop waits that long.
func (r *RoutingTimer) Stop() {
	r.mu.Lock()
	r.stopped = true
	if r.t != nil {
		r.t.Stop()
	}
	if r.sending == 0 {
		r.mu.Unlock()
		return
	}
	if r.idle == nil {
		r.idle = make(chan struct{})
	}
	idle := r.idle
	r.mu.Unlock()
	t := time.NewTimer(StopWait)
	defer t.Stop()
	select {
	case <-idle:
	case <-t.C:
		r.mu.Lock()
		r.abandoned = r.sending > 0
		r.abandonedTotal += uint64(r.sending)
		r.mu.Unlock()
	}
}

// AbandonedTotal returns how many calls of the send function Stop
// stopped waiting for, returned or not: unlike Abandoned, it never falls.
func (r *RoutingTimer) AbandonedTotal() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.abandonedTotal
}

// Abandoned returns how many calls of the send function Stop stopped
// waiting for that have not returned yet: a gauge, 0 once they returned
// (AbandonedTotal keeps the count).
func (r *RoutingTimer) Abandoned() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.abandoned {
		return 0
	}
	return r.sending
}
