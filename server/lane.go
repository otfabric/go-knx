// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/cemi"
)

// The telegrams that reach the server over UDP, from a tunnelling client
// or a routing sender, are decided (TelegramAuthorizer) and distributed
// (Subscribe, the virtual devices) off the UDP read loop, which serves
// every UDP client: on a lane, a goroutine that takes the telegrams of one
// tunnelling connection, or of one routing sender, in their order. A lane
// runs while it has telegrams; the lanes that run at the same time are
// counted, in all and per source (sourceOf), and a lane takes
// laneWaiting telegrams besides the one it decides. Without a
// TelegramAuthorizer, taps or devices there is no code of the application
// to run and a telegram is distributed on the read loop, unless its lane
// runs (the order). Over TCP the connection's own goroutine decides and
// distributes, as it reads: it holds that connection only.
const (
	// maxTunnelLanes bounds the tunnelling connections over UDP whose
	// telegrams are decided at the same time; a source runs at most
	// shareOf(maxTunnelLanes) of them.
	maxTunnelLanes = 16
	// maxRoutingLanes bounds the routing senders whose indications are
	// decided at the same time; a source runs at most
	// shareOf(maxRoutingLanes) of them.
	maxRoutingLanes = 16
	// laneWaiting bounds the telegrams that wait on a lane for the one it
	// decides.
	laneWaiting = 4
)

// telegramDecisionTimeout is the deadline of a TelegramAuthorizer: the
// wait of a tunnelling client for its L_Data.con (3 s, as
// tunnel.DefaultConfirmTimeout). A variable for the tests.
var telegramDecisionTimeout = 3 * time.Second

// shareOf is the share of one source in a budget of n: an eighth, at
// least 1.
func shareOf(n int) int { return max(1, n/8) }

// sourceOf is the source a request from a is counted to: the IPv4
// address, or the /64 of an IPv6 address. It is the network peer, not
// authenticated: a UDP source can be forged, and behind NAT it is the
// NAT's.
func sourceOf(a netip.AddrPort) netip.Prefix {
	ip := a.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	p, _ := ip.Prefix(64)
	return p
}

// Refusals of a telegram whose lane cannot take it.
var (
	errLaneFull          = fmt.Errorf("server: %d telegrams wait for the decision of the connection's telegram", laneWaiting)
	errTelegramLanesBusy = errors.New("server: telegram decisions in progress")
)

// laneState is what a lane does.
type laneState uint8

const (
	laneIdle    laneState = iota
	lanePending           // it has telegrams and waits for a place in the budget
	laneRunning           // a goroutine decides its telegrams
)

// lane takes the telegrams of a tunnelling connection over UDP or of a
// routing sender, in their order.
type lane struct {
	src     netip.Prefix
	routing bool
	own     bool           // the lane of the server's own device's repetitions
	from    netip.AddrPort // the routing sender
	jobs    []laneJob      // waiting; s.lmu
	state   laneState      // s.lmu
}

// laneJob is a telegram on a lane: ld from p, on connection c (nil for
// routing); with own, a frame the server's own device repeats.
type laneJob struct {
	p   peer
	c   *tconn
	ld  *cemi.LData
	own bool
}

// laneBudget is the budget of the tunnelling lanes or of the routing
// lanes: the lanes that run, those of each source, and the lanes that
// wait for a place, in their order; s.lmu.
type laneBudget struct {
	limit   int
	running int
	by      map[netip.Prefix]int
	pending []*lane
}

func newLaneBudget(limit int) *laneBudget {
	return &laneBudget{limit: limit, by: map[netip.Prefix]int{}}
}

// budget returns the budget of l.
func (s *Server) budget(l *lane) *laneBudget {
	if l.own {
		return s.ownLanes
	}
	if l.routing {
		return s.routingLanes
	}
	return s.tunnelLanes
}

// hasTelegramCode reports whether a telegram runs code of the
// application: a TelegramAuthorizer, a tap or a virtual device.
func (s *Server) hasTelegramCode() bool {
	if s.o.telegramAuth != nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.taps) > 0 || len(s.devices) > 0
}

// offLoop puts j on lane l and reports whether it did; false with a nil
// error when no lane is needed (no code of the application and l is
// idle), and the caller handles j itself.
//
// A lane that is idle starts when the budget has a place and its source
// runs fewer than its share of lanes. Otherwise it waits for a place
// (pending), unless the budget is full and its source has its share: a
// source that has its share waits for the end of one of its own lanes,
// and one that has less for the next place; neither is refused while it
// waits, so that a host with more tunnelling connections than its share
// sends one after another. A lane takes laneWaiting telegrams besides
// the one it decides; past that, and past limit pending lanes, a
// telegram is refused.
func (s *Server) offLoop(l *lane, j laneJob) (bool, error) {
	code := s.hasTelegramCode()
	s.lmu.Lock()
	defer s.lmu.Unlock()
	switch l.state {
	case laneRunning:
		if len(l.jobs) >= laneWaiting {
			return false, errLaneFull
		}
		l.jobs = append(l.jobs, j)
		return true, nil
	case lanePending:
		if len(l.jobs) > laneWaiting {
			return false, errLaneFull
		}
		l.jobs = append(l.jobs, j)
		return true, nil
	case laneIdle:
	}
	if !code {
		return false, nil
	}
	b := s.budget(l)
	full, share := b.running >= b.limit, b.by[l.src] >= shareOf(b.limit)
	switch {
	case full && share:
		return false, fmt.Errorf("%w: %d in all, %d from %s", errTelegramLanesBusy, b.running, b.by[l.src], l.src)
	case len(b.pending) >= b.limit && (full || share):
		return false, fmt.Errorf("%w: %d waiting", errTelegramLanesBusy, len(b.pending))
	}
	l.jobs = append(l.jobs, j)
	if l.routing {
		s.routes[l.from] = l
	}
	if full || share {
		l.state = lanePending
		b.pending = append(b.pending, l)
		return true, nil
	}
	s.startLane(b, l)
	return true, nil
}

// startLane gives l a place in b and starts its goroutine; s.lmu is held.
func (s *Server) startLane(b *laneBudget, l *lane) {
	b.running++
	b.by[l.src]++
	l.state = laneRunning
	s.wg.Add(1)
	go s.runLane(l)
}

// runLane decides the telegrams of l, one after another, until it has
// none; then it gives back its place in the budget, to the first pending
// lane whose source has less than its share.
func (s *Server) runLane(l *lane) {
	defer s.wg.Done()
	for {
		s.lmu.Lock()
		if len(l.jobs) == 0 {
			s.endLane(l)
			s.lmu.Unlock()
			return
		}
		j := l.jobs[0]
		l.jobs[0] = laneJob{}
		l.jobs = l.jobs[1:]
		s.lmu.Unlock()
		switch {
		case j.own:
			s.distribute(Telegram{Origin: FromServer, Frame: j.ld}, nil, true)
		case j.c != nil:
			j.c.deliver(j.p, j.ld, true)
		default:
			s.route(j.p, j.ld, true)
		}
	}
}

// endLane ends l, which has no telegrams, and passes its place on; s.lmu
// is held.
func (s *Server) endLane(l *lane) {
	b := s.budget(l)
	l.state = laneIdle
	if l.routing {
		delete(s.routes, l.from)
	}
	b.running--
	if b.by[l.src]--; b.by[l.src] <= 0 {
		delete(b.by, l.src)
	}
	for i, p := range b.pending {
		if b.by[p.src] < shareOf(b.limit) {
			b.pending = append(b.pending[:i], b.pending[i+1:]...)
			s.startLane(b, p)
			return
		}
	}
}

// deliver decides ld, a telegram of the client of c from p, and
// distributes and confirms it when it is allowed; refused, the client
// gets a negative L_Data.con. app is distribute's.
func (c *tconn) deliver(p peer, ld *cemi.LData, app bool) {
	if err := c.s.authorizeTelegram(c, p, FromTunnel, ld); err != nil {
		c.s.o.logger.Debugf("server: channel %d: telegram to %04X refused: %v", c.channel, ld.Destination, err)
		c.confirm(ld, false)
		return
	}
	// Deliver first, then confirm: an L_Data.con says the telegram is on
	// the network, so the devices have it when the client learns it was
	// sent.
	con := ld.Clone()
	c.s.distribute(Telegram{Origin: FromTunnel, Channel: c.channel, Frame: ld}, c, app)
	c.confirm(con, true)
}

// tunnelled takes ld, a telegram of the client of c from p, after the
// server's checks: over UDP on the connection's lane when one is needed,
// otherwise at once. A telegram the lane cannot take is refused: a
// negative L_Data.con and an EventTelegramRefused.
func (c *tconn) tunnelled(p peer, ld *cemi.LData) {
	if c.tcp != nil {
		c.deliver(p, ld, true)
		return
	}
	queued, err := c.s.offLoop(c.lane, laneJob{p: p, c: c, ld: ld})
	switch {
	case queued:
	case err == nil:
		// No code of the application to run: on the read loop, which
		// runs none (a tap or device added meanwhile has the next).
		c.deliver(p, ld, false)
	default:
		c.s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(p.addr), "telegram_decisions")
		c.s.o.logger.Debugf("server: channel %d: telegram to %04X refused: %v", c.channel, ld.Destination, err)
		if c.s.o.events != nil {
			e := c.s.connEvent(EventTelegramRefused, c)
			e.Remote, e.Origin, e.Frame, e.Err = p.addr, FromTunnel, ld.Clone(), err
			c.s.emit(e)
		}
		c.confirm(ld, false)
	}
}

// route decides ld, a routing indication from p, and distributes it when
// it is allowed. app is distribute's.
func (s *Server) route(p peer, ld *cemi.LData, app bool) {
	if err := s.authorizeTelegram(nil, p, FromRouting, ld); err != nil {
		s.o.logger.Debugf("server: routing indication from %s to %04X refused: %v", p.addr, ld.Destination, err)
		return
	}
	s.distribute(Telegram{Origin: FromRouting, Frame: ld}, nil, app)
}

// routed takes ld, a routing indication from p: on the sender's lane when
// one is needed, otherwise at once. An indication the lane cannot take is
// discarded and counted (OnDropped "routing_decisions"; the reporter logs
// how many, coalesced).
func (s *Server) routed(p peer, ld *cemi.LData) {
	s.lmu.Lock()
	l := s.routes[p.addr]
	s.lmu.Unlock()
	if l == nil {
		// A lane that ends meanwhile is not taken again: offLoop starts
		// this one, or finds it idle.
		l = &lane{src: sourceOf(p.addr), routing: true, from: p.addr}
	}
	queued, err := s.offLoop(l, laneJob{p: p, ld: ld})
	switch {
	case queued:
	case err == nil:
		s.route(p, ld, false)
	default:
		s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(p.addr), "routing_decisions")
		if s.discarded.Add(1) == 1 {
			s.rep.Flush()
		}
	}
}

// repeated takes f, a frame the server's own device repeats (its
// transport layer's answer that was not acknowledged), from the janitor:
// on the server's own lane when there is code of the application to run,
// otherwise at once. A repetition the lane cannot take is dropped and
// counted (OnDropped "repetitions"); the device repeats it again.
func (s *Server) repeated(f *cemi.LData) {
	queued, err := s.offLoop(s.ownLane, laneJob{ld: f, own: true})
	switch {
	case queued:
	case err == nil:
		s.distribute(Telegram{Origin: FromServer, Frame: f}, nil, false)
	default:
		s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(s.Addr()), "repetitions")
		s.o.logger.Debugf("server: repetition of the device's answer to %s dropped: %v", knx.IndividualAddress(f.Destination), err)
	}
}
