// SPDX-License-Identifier: MIT

// Package server is a KNXnet/IP server: it answers discovery (search,
// extended search) and description requests, accepts tunnelling
// connections from KNXnet/IP clients, and optionally routes over IP
// multicast. Behind it is a virtual KNX network instead of a physical
// line: telegrams of one client are confirmed to it and delivered to the
// other clients, to the virtual devices (package device) and, with
// routing, to the multicast group.
//
// What it implements:
//   - core services: search, extended search, description, connect,
//     connection state, disconnect;
//   - tunnelling over UDP and over TCP ([WithTCP], on by default): the
//     link layer (including the extended CRI that requests an address and
//     route back endpoints) and the busmonitor layer
//     ([WithConcurrentBusmonitor] lets it coexist with tunnels); over TCP
//     also the tunnelling feature services (tunnelling v2);
//   - device management connections (local property read and write of
//     the server's interface objects) and remote device management of the
//     server's own device through a tunnel (property read, write and
//     description), with [WithToolKey] secured by KNX Data Secure tool
//     access;
//   - routing indications ([WithRouting]), queued and paced by routing
//     flow control: at most [WithRoutingRate] per second, and a pause
//     after a ROUTING_BUSY from another router;
//   - KNX IP Secure: secure tunnelling sessions over TCP and UDP
//     ([WithSecure], ended after [WithSecureSessionTimeout] idle) and
//     secure routing ([WithSecureRouting]).
//
// Raw tunnelling and other connection types are refused with the standard
// status codes. It is not an emulation of a KNX TP line or of a physical
// device's management.
//
// An application enforces its own admission and access rules with two
// decision points, both supplemental (they run after the server's own
// checks and can only refuse): [WithConnectAuthorizer] for every
// CONNECT_REQUEST, and [WithTelegramAuthorizer] for every telegram that
// reaches the virtual network from a tunnel or from routing. A decision
// that fails, panics or allows after the server or the connection ended
// refuses. [WithEvents] reports the security-relevant facts (connections
// opened, refused and ended, authentication of secure sessions, limits,
// decisions) as typed [Event] values keyed by connection; [Server.CloseConnection]
// ends a connection. SECURITY.md documents each decision point.
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/datasecure"
	"github.com/otfabric/go-knx/device"
	"github.com/otfabric/go-knx/internal/backoff"
	"github.com/otfabric/go-knx/internal/flowctl"
	"github.com/otfabric/go-knx/internal/guard"
	"github.com/otfabric/go-knx/internal/mcast"
	"github.com/otfabric/go-knx/internal/report"
	"github.com/otfabric/go-knx/internal/udp"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/mgmt"
	"github.com/otfabric/go-knx/secure"
)

// Origin tells where a telegram came from.
type Origin int

// Origins of telegrams.
const (
	// FromTunnel is a telegram a tunnelling client sent.
	FromTunnel Origin = iota
	// FromRouting is a routing indication from the multicast group.
	FromRouting
	// FromDevice is a telegram of a virtual device.
	FromDevice
	// FromServer is a telegram the application sent with [Server.Send].
	FromServer
)

// Telegram is a telegram on the server's virtual network. Each Subscribe
// callback gets its own copy of the frame: what it changes reaches
// neither the network nor the other callbacks.
type Telegram struct {
	Origin Origin
	// Channel is the tunnelling channel of a FromTunnel telegram.
	Channel uint8
	Frame   *cemi.LData
}

// Connection describes a KNXnet/IP connection: tunnelling, busmonitor or
// device management.
type Connection struct {
	// ID identifies the connection for the life of the Server, unlike
	// Channel, which a later connection takes again: Event.Conn, and the
	// argument of CloseConnection.
	ID       uint64
	Kind     ConnectionKind
	Channel  uint8
	Address  knx.IndividualAddress
	Control  netip.AddrPort
	Data     netip.AddrPort
	LastSeen time.Time
}

// Server is a KNXnet/IP server.
type Server struct {
	o      options
	main   *net.UDPConn
	disc   *net.UDPConn // multicast listener when main cannot join
	group  netip.AddrPort
	ifIP   netip.Addr
	flow   *flowctl.Controller // routing flow control
	routeQ chan []byte         // routing indications to send

	tcpLn     *net.TCPListener
	tcpConns  map[*tcpConn]struct{}
	props     *propStore
	mgmt      *mgmt.Responder
	startTime time.Time

	nameMu sync.Mutex
	name   string // the friendly name, writable by device management

	mu      sync.Mutex
	conns   map[uint8]*tconn
	next    uint8
	devices []*device.Device
	taps    map[int]func(Telegram)
	tapID   int
	started bool
	closed  bool

	sessionID uint16 // last secure session identifier
	usessions map[uint16]*udpSession
	rtimer    *secure.RoutingTimer // secure routing
	rsynced   chan struct{}        // closed when its synchronisation has ended
	closing   chan struct{}
	wg        sync.WaitGroup
	// abandon is closed report.StopWait after Close began, or once the
	// server's goroutines ended: the waits for application code (taps,
	// devices, decisions) end then, and the calls in progress are
	// abandoned, counted in calls.
	abandon     chan struct{}
	abandonOnce sync.Once

	// ctx is cancelled by Close: the context of the decisions.
	ctx    context.Context
	cancel context.CancelFunc
	lastID uint64 // the last connection identifier given; s.mu
	mon    bool   // metrics are configured: build the per-frame arguments

	// deciding counts the CONNECT_REQUESTs over UDP whose ConnectAuthorizer
	// has not returned, decidingBy those of each source; s.mu. At
	// maxConnectDecisions, or a source's share of them, the next is
	// refused.
	deciding   int
	decidingBy map[netip.Prefix]int
	// decisionTimeout and telegramTimeout are the deadlines of a connect
	// and a telegram decision (connectDecisionTimeout and
	// telegramDecisionTimeout when the server was made).
	decisionTimeout time.Duration
	telegramTimeout time.Duration

	// The lanes that decide and distribute telegrams off the UDP read
	// loop (lane.go); lmu. tunnelLanes and routingLanes are their
	// budgets; routes are the lanes of the routing senders.
	lmu          sync.Mutex
	tunnelLanes  *laneBudget
	routingLanes *laneBudget
	routes       map[netip.AddrPort]*lane

	// ownLanes is the budget of the lane that distributes the frames the
	// server's own device repeats (janitor); lmu.
	ownLanes *laneBudget
	ownLane  *lane

	// rep calls the application's logger and metrics, events its event
	// hook (report.go); applog is the application's logger, guarded.
	rep    *report.Reporter
	events *guard.Delivery[Event]
	applog knx.Logger
	// calls counts the application calls Close abandoned.
	calls guard.Calls
	// discarded counts the routing indications discarded at their share
	// since the reporter last logged them; lastDiscard is when it did
	// (its goroutine only); later is set while a log waits for the next
	// second.
	discarded   atomic.Uint64
	lastDiscard time.Time
	later       atomic.Bool
}

// New returns a server; [Server.Start] or [Server.Serve] opens its
// sockets.
func New(opts ...Option) (*Server, error) {
	o := defaultOptions()
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, err
		}
	}
	if o.secure != nil {
		if !o.tcp {
			return nil, invalid("WithSecure needs TCP (WithTCP(true))")
		}
		for id, u := range o.secure.users {
			if u.Address == 0 {
				continue
			}
			ours := false
			for _, a := range o.tunnels {
				ours = ours || a == u.Address
			}
			if !ours {
				return nil, invalid("secure user %d: %s is not a tunnelling address", id, u.Address)
			}
		}
	}
	if o.secureRouting != nil && !o.routing {
		return nil, invalid("WithSecureRouting needs WithRouting(true)")
	}
	o.metrics = guard.Metrics(o.metrics, o.logger)
	s := &Server{o: o, usessions: map[uint16]*udpSession{}, conns: map[uint8]*tconn{}, tcpConns: map[*tcpConn]struct{}{}, taps: map[int]func(Telegram){}, closing: make(chan struct{}), abandon: make(chan struct{}), rsynced: make(chan struct{}), startTime: time.Now(),
		mon: !guard.IsNop(o.metrics), decidingBy: map[netip.Prefix]int{}, tunnelLanes: newLaneBudget(maxTunnelLanes), routingLanes: newLaneBudget(maxRoutingLanes), routes: map[netip.AddrPort]*lane{}}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.decisionTimeout, s.telegramTimeout = connectDecisionTimeout, telegramDecisionTimeout
	// The application's logger and metrics are called by the reporter,
	// its event hook by the event delivery, so that no goroutine of the
	// server waits for them.
	s.applog = o.logger
	s.rep = report.New("server: ", o.logger, o.metrics, func() net.Addr { return net.UDPAddrFromAddrPort(s.Addr()) }, s.flushDiscards)
	s.o.logger, s.o.metrics = s.rep.Logger(), s.rep.Metrics()
	s.events = guard.NewDelivery("server.WithEvents", eventQueue, func(e Event, lost uint64) {
		e.LostBefore = lost
		o.events(e)
	}, func(fail *guard.Failure) { guard.Report(s.o.logger, fail) })
	s.ownLanes = newLaneBudget(1)
	s.ownLane = &lane{own: true}
	if o.routing {
		s.flow = flowctl.New(o.routingRate)
		s.flow.SetMaxPause(o.routingMaxPause)
		s.flow.SetMaxCount(o.routingMaxCount)
		s.routeQ = make(chan []byte, o.queueSize)
	}
	s.props = &propStore{s: s}
	s.name = o.name
	s.mgmt = &mgmt.Responder{Address: o.address, Descriptor: DeviceDescriptor, Properties: s.props}
	if o.toolKey != nil {
		t, err := datasecure.NewTable(nil, nil, 0)
		if err != nil {
			return nil, err
		}
		t.SetToolKey(o.address, *o.toolKey)
		s.mgmt.Security = t
	}
	return s, nil
}

// AddDevice adds a virtual device to the network.
func (s *Server) AddDevice(d *device.Device) {
	s.mu.Lock()
	s.devices = append(s.devices, d)
	s.mu.Unlock()
}

// Subscribe calls f, synchronously, for every telegram on the virtual
// network; it must not block. The returned function removes it.
//
// f is called from the goroutine that distributes the telegram, which
// waits for it: for a telegram of a tunnelling client or a routing sender
// over UDP the goroutine that decides that connection's or sender's
// telegrams (WithTelegramAuthorizer), never the UDP read loop or the
// janitor; over TCP the connection's goroutine; for the server's own
// telegrams a goroutine of the server's own; or the caller of Send,
// GroupWrite or Transmit. It may call the server's methods, the
// returned function and Close included: Close waits for an f in progress
// at most one second, then abandons it (counted in Stats), and does not
// wait for the f that called it (Close). Several goroutines may
// call f at the same time. An f that does not return normally (a panic,
// runtime.Goexit) is stopped there and logged at error level with its
// stack; the telegram is distributed as if f had returned.
func (s *Server) Subscribe(f func(Telegram)) (cancel func()) {
	s.mu.Lock()
	s.tapID++
	id := s.tapID
	s.taps[id] = f
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.taps, id)
		s.mu.Unlock()
	}
}

// Start opens the sockets and starts serving in the background. A Start
// that fails leaves no socket open. ctx bounds the name resolution of
// Start; the server, and with secure routing its timer synchronisation,
// run until Close.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return fmt.Errorf("%w: server: already started", knx.ErrInvalidOption)
	}
	s.started = true
	s.mu.Unlock()

	listen, err := udp.ResolveEndpoint(ctx, s.o.listen, knxnetip.Port)
	if err != nil {
		return err
	}
	if s.group, err = udp.ResolveEndpoint(ctx, s.o.group, knxnetip.Port); err != nil {
		return err
	}
	if !s.group.Addr().IsMulticast() {
		return invalid("multicast group %s", s.group)
	}
	var ifi *net.Interface
	if s.o.iface != "" {
		if ifi, s.ifIP, err = udp.InterfaceIPv4(s.o.iface); err != nil {
			return err
		}
	}
	discGroup := netip.AddrPortFrom(knxnetip.MulticastAddress, knxnetip.Port)
	needGroup := s.o.routing || s.o.discovery
	sameSocket := needGroup && (listen.Addr().IsUnspecified() && listen.Port() == s.group.Port() &&
		(!s.o.discovery || !s.o.routing || s.group.Port() == knxnetip.Port))
	// The sockets are published under s.mu, so that Addr and Close may
	// run concurrently with Start (Serve in another goroutine).
	var main, disc *net.UDPConn
	var preTCP *net.TCPListener // bound with an ephemeral UDP port
	if sameSocket {
		join := s.group
		if !s.o.routing {
			join = discGroup
		}
		if main, err = mcast.Listen(ifi, join, false, s.o.ttl); err != nil {
			return fmt.Errorf("server: %w", err)
		}
		if s.ifIP.IsValid() {
			ip := s.ifIP
			_ = mcast.Configure(main, &ip, false, s.o.ttl)
		}
	} else {
		if main, preTCP, err = listenUDPTCP(listen, s.o.tcp); err != nil {
			return fmt.Errorf("server: listen %s: %w", listen, err)
		}
		if s.o.routing {
			_ = main.Close()
			if preTCP != nil {
				_ = preTCP.Close()
			}
			return invalid("routing needs the listen port to be the multicast group's port %d", s.group.Port())
		}
		if s.o.discovery {
			if disc, err = mcast.Listen(ifi, discGroup, false, 1); err != nil {
				s.o.logger.Warnf("server: discovery disabled: %v", err)
				disc = nil
			}
		}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = main.Close()
		if disc != nil {
			_ = disc.Close()
		}
		if preTCP != nil {
			_ = preTCP.Close()
		}
		return knx.ErrClosed
	}
	s.main, s.disc = main, disc
	// The reporter and the event delivery start with the sockets, under
	// s.mu: a Close that runs from here on stops them.
	s.rep.Start()
	if s.o.events != nil {
		s.events.Start()
	}
	// TCP (core v2) on the same address and port as UDP.
	if s.o.tcp && preTCP != nil {
		s.tcpLn = preTCP
	} else if s.o.tcp {
		la := udp.AddrPortOf(main.LocalAddr())
		ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(la))
		if err != nil {
			s.o.logger.Warnf("server: TCP disabled: %v", err)
			s.o.tcp = false
		} else {
			s.tcpLn = ln
		}
	}
	s.wg.Add(2)
	if disc != nil {
		s.wg.Add(1)
	}
	if s.tcpLn != nil {
		s.wg.Add(1)
	}
	if s.o.routing {
		s.wg.Add(1)
	}
	// The timer is published with the sockets, under s.mu: a Close that
	// runs from here on stops it.
	var rtimer *secure.RoutingTimer
	if s.o.routing && s.o.secureRouting != nil {
		s.wg.Add(1) // the timer synchronisation
		rtimer = secure.NewRoutingTimer(s.o.secureRouting.key, s.o.serial, s.o.secureRouting.latency, func(m *knxnetip.TimerNotify) { s.write(s.group, m) })
		s.rtimer = rtimer
	}
	s.mu.Unlock()
	s.o.logger.Infof("server: listening on %s (tcp %t, discovery %t, routing %t)", main.LocalAddr(), s.o.tcp, s.o.discovery, s.o.routing)
	go s.worker("UDP read loop", func() { s.readLoop(main.ReadFromUDPAddrPort) })
	if rtimer != nil {
		go func() {
			defer s.wg.Done()
			// The synchronisation outlives Start: it keeps the values of
			// ctx but not its cancellation or deadline, so that it always
			// takes its whole window. Close ends it.
			sctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
			defer cancel()
			go func() {
				select {
				case <-s.closing:
					cancel()
				case <-sctx.Done():
				}
			}()
			rtimer.Synchronize(sctx)
			close(s.rsynced)
		}()
	}
	go s.worker("janitor", s.janitor)
	if disc != nil {
		go s.worker("discovery read loop", func() { s.readLoop(disc.ReadFromUDPAddrPort) })
	}
	if s.tcpLn != nil {
		accept, sem := s.tcpLn.AcceptTCP, make(chan struct{}, s.maxTCP())
		go s.worker("TCP accept loop", func() { s.acceptLoop(accept, sem) })
	}
	if s.o.routing {
		go s.worker("routing sender", s.routingSender)
	}
	return nil
}

// routingSender sends the queued routing indications, paced by the flow
// control: the minimum gap between indications and the pause and
// reduced rate after a ROUTING_BUSY. It runs under worker.
func (s *Server) routingSender() {
	for {
		select {
		case b := <-s.routeQ:
			for d := s.flow.Delay(); d > 0; d = s.flow.Delay() {
				t := time.NewTimer(d)
				select {
				case <-t.C:
				case <-s.closing:
					t.Stop()
					return
				}
			}
			s.flow.Sent()
			s.writeRouting(&knxnetip.RoutingIndication{CEMI: b})
		case <-s.closing:
			return
		}
	}
}

// listenUDPTCP opens the UDP socket and, with tcp, the TCP listener on the
// same port. With port 0 it takes an ephemeral TCP port, which the system
// has checked, and tries until UDP is free on it too: the other way round
// a free UDP port can fall in a range Windows reserves for TCP. With a
// fixed port the TCP listener is opened later by Start.
func listenUDPTCP(listen netip.AddrPort, tcp bool) (*net.UDPConn, *net.TCPListener, error) {
	if listen.Port() != 0 || !tcp {
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(listen))
		return c, nil, err
	}
	return ephemeralUDPTCP(listen, net.ListenUDP)
}

// ephemeralUDPTCP is the port 0 case of listenUDPTCP.
func ephemeralUDPTCP(listen netip.AddrPort, listenUDP func(string, *net.UDPAddr) (*net.UDPConn, error)) (*net.UDPConn, *net.TCPListener, error) {
	var last error
	for range 20 {
		ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(listen))
		if err != nil {
			return nil, nil, err
		}
		c, err := listenUDP("udp4", net.UDPAddrFromAddrPort(ln.Addr().(*net.TCPAddr).AddrPort()))
		if err == nil {
			return c, ln, nil
		}
		last = err
		_ = ln.Close()
	}
	return nil, nil, fmt.Errorf("no port free for UDP and TCP: %w", last)
}

// busmonitorFrame returns the L_Busmon.ind of a telegram for busmonitor
// connections: the TP1 frame with a status and a timestamp (milliseconds
// since the server started, modulo 2^16). Extended frames have no TP1
// standard format and are not monitored.
func (s *Server) busmonitorFrame(f *cemi.LData) []byte {
	raw, err := cemi.TP1Frame(f)
	if err != nil {
		return nil
	}
	ms := uint16(time.Since(s.startTime).Milliseconds() & 0xFFFF)
	b, err := cemi.Marshal(&cemi.Raw{MsgCode: cemi.LBusmonInd, AddInfo: []cemi.AdditionalInfo{
		{Type: cemi.AddInfoBusmonitorStatus, Data: []byte{0x00}},
		{Type: cemi.AddInfoTimestamp, Data: []byte{byte(ms >> 8), byte(ms & 0xFF)}},
	}, Data: raw})
	if err != nil {
		return nil
	}
	return b
}

// Serve starts the server and blocks until ctx is done, then closes it.
func (s *Server) Serve(ctx context.Context) error {
	if err := s.Start(ctx); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
	case <-s.closing:
	}
	return s.Close()
}

// Addr returns the local endpoint of the server's socket.
func (s *Server) Addr() netip.AddrPort {
	s.mu.Lock()
	main := s.main
	s.mu.Unlock()
	if main == nil {
		return netip.AddrPort{}
	}
	return udp.AddrPortOf(main.LocalAddr())
}

// Connections returns the open tunnelling connections.
func (s *Server) Connections() []Connection {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Connection, 0, len(s.conns))
	for _, c := range s.conns {
		c.mu.Lock()
		out = append(out, Connection{ID: c.id, Kind: c.kind, Channel: c.channel, Address: c.addr, Control: c.ctrl, Data: c.data, LastSeen: c.lastSeen})
		c.mu.Unlock()
	}
	return out
}

// Close disconnects every client, stops the goroutines and closes the
// sockets. It waits for the application's code in progress (taps, device
// handlers, decisions, the event hook) at most report.StopWait (1 s),
// then abandons it, counted in Stats. Called on a goroutine the library
// runs application code on (a tap, a handler, a decision or the event
// hook of this server, or a callback of another server, client or Conn),
// it does not wait for the calls in progress of those kinds: it abandons
// them at once, counted in Stats, and returns promptly.
func (s *Server) Close() error {
	// Called from a call of the application's code that the server waits
	// for, Close must not wait for it.
	self := guard.OnCallbackGoroutine()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	conns := make([]*tconn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	main, disc, ln, rtimer := s.main, s.disc, s.tcpLn, s.rtimer
	tcps := make([]*tcpConn, 0, len(s.tcpConns))
	for t := range s.tcpConns {
		tcps = append(tcps, t)
	}
	s.mu.Unlock()
	for _, c := range conns {
		s.disconnect(c, true, ReasonClose, nil)
	}
	if rtimer != nil {
		rtimer.Stop()
	}
	close(s.closing)
	// The application's code in progress has until the deadline to
	// return; then it is abandoned.
	deadline := time.Now().Add(report.StopWait)
	grace := time.AfterFunc(report.StopWait, s.abandonCalls)
	if self && s.calls.Running() > 0 {
		s.abandonCalls()
	}
	events := deadline
	if self && s.events.Running() > 0 {
		events = time.Now()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, t := range tcps {
		t.close()
	}
	if main != nil {
		_ = main.Close()
	}
	if disc != nil {
		_ = disc.Close()
	}
	// The server's goroutines end: none waits for application code past
	// the deadline (s.abandon ends their waits; the calls they abandon
	// are counted in s.calls).
	s.wg.Wait()
	grace.Stop()
	s.abandonCalls()
	// The events and reports of the server's goroutines are made before
	// Close returns, within the same deadline; past it Close abandons
	// them, counted (Stats).
	s.stopReporting(events, deadline)
	return nil
}

// abandonCalls ends the waits for application code.
func (s *Server) abandonCalls() { s.abandonOnce.Do(func() { close(s.abandon) }) }

func (s *Server) write(to netip.AddrPort, m knxnetip.Message) {
	b, err := knxnetip.Marshal(m)
	if err != nil {
		// A frame that does not encode can follow from a peer's request.
		s.o.logger.Debugf("server: encode %s: %v", m.Service(), err)
		return
	}
	s.writeRaw(to, b, m.Service())
}

// writeRaw sends an encoded frame from the main socket.
func (s *Server) writeRaw(to netip.AddrPort, b []byte, service knxnetip.ServiceType) {
	// A write deadline: a multicast send the system blocks must not stall
	// the reader and the distribution.
	_ = s.main.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := s.main.WriteToUDPAddrPort(b, to); err != nil {
		s.o.logger.Debugf("server: write %s to %s: %v", service, to, err)
		return
	}
	if s.mon {
		s.o.metrics.OnFrameSent(net.UDPAddrFromAddrPort(to), uint16(service), len(b))
	}
}

// endpoint returns the server's endpoint as seen from peer.
func (s *Server) endpoint(peer netip.AddrPort) knxnetip.HPAI {
	ip := s.ifIP
	if !ip.IsValid() {
		if la := udp.AddrPortOf(s.main.LocalAddr()); la.Addr().IsValid() && !la.Addr().IsUnspecified() {
			ip = la.Addr()
		} else if x, err := udp.LocalIPFor(peer); err == nil {
			ip = x
		}
	}
	return knxnetip.NewHPAI(netip.AddrPortFrom(ip, s.Addr().Port()))
}

// dataEndpoint is the data endpoint announced in a CONNECT_RESPONSE. A
// client that asked for route back (NAT) gets the route back endpoint
// 0.0.0.0:0 too: behind NAT the server's own address is not the one the
// client reaches it by, and the client keeps sending to where it sent the
// CONNECT_REQUEST.
func (s *Server) dataEndpoint(m *knxnetip.ConnectRequest, from netip.AddrPort) knxnetip.HPAI {
	if m.Control.IsRouteBack() || m.Data.IsRouteBack() {
		return knxnetip.RouteBackHPAI()
	}
	return s.endpoint(from)
}

// worker runs fn, a loop of the server's own, on the calling goroutine,
// which the caller has counted in s.wg. The application code fn calls
// directly, a knx.Logger or knx.Metrics method, may end the goroutine with
// runtime.Goexit (a panic in it is recovered where it is called, and the
// callbacks run through guard.Run are contained there). Then a new
// goroutine runs fn again, unless the server is closing, and the count in
// s.wg passes to it; the exit is logged from the new goroutine through
// guard.Run, so that a logger that calls runtime.Goexit again cannot end
// it. A panic of the library itself is not contained.
func (s *Server) worker(name string, fn func()) {
	returned := false
	defer func() {
		if returned {
			s.wg.Done()
			return
		}
		if p := recover(); p != nil {
			s.wg.Done()
			panic(p)
		}
		select {
		case <-s.closing:
			s.wg.Done()
			return
		default:
		}
		fail := &guard.Failure{Name: "knx.Logger or knx.Metrics on the server's " + name, Value: guard.ErrGoexit, Stack: debug.Stack()}
		go func() {
			// A logger that fails here has nowhere else to report to.
			_ = guard.Run("knx.Logger", func() { guard.Report(s.o.logger, fail) })
			s.worker(name, fn)
		}()
	}()
	fn()
	returned = true
}

// readLoop reads a socket with read until it is closed. After a read
// error it reads on, but only after a pause that grows while errors
// follow each other (internal/backoff), and it ends when the server
// closes during a pause. It runs under worker.
func (s *Server) readLoop(read func([]byte) (int, netip.AddrPort, error)) {
	buf := make([]byte, knxnetip.MaxFrameLen+1)
	var retry backoff.Loop
	for {
		n, from, err := read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.o.logger.Debugf("server: read: %v", err)
			if !retry.Wait(s.closing) {
				return
			}
			continue
		}
		retry.Reset()
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		m, err := knxnetip.Parse(buf[:n])
		if err != nil {
			s.o.metrics.OnDecodeError(net.UDPAddrFromAddrPort(from), err)
			s.o.logger.Debugf("server: drop datagram from %s: %v", from, err)
			continue
		}
		if s.mon {
			s.o.metrics.OnFrameReceived(net.UDPAddrFromAddrPort(from), uint16(m.Service()), n)
		}
		if s.handleUDPSecure(from, m) {
			continue
		}
		s.handle(peer{addr: from}, m)
	}
}

func reply(h knxnetip.HPAI, from netip.AddrPort) netip.AddrPort {
	if h.IsRouteBack() {
		return from
	}
	return h.Addr
}

// reply answers a peer: over its TCP connection, or over UDP to the
// endpoint of h (the source of the datagram for route back endpoints).
func (s *Server) reply(p peer, h knxnetip.HPAI, m knxnetip.Message) {
	if p.tcp != nil {
		p.tcp.write(m)
		return
	}
	if p.us != nil {
		s.writeSession(p.us, reply(h, p.addr), m)
		return
	}
	s.write(reply(h, p.addr), m)
}

func (s *Server) handle(p peer, m knxnetip.Message) {
	from := p.addr
	switch m := m.(type) {
	case *knxnetip.SearchRequest:
		if m.Discovery.Protocol != knxnetip.IPv4UDP || p.tcp != nil {
			return
		}
		s.write(reply(m.Discovery, from), &knxnetip.SearchResponse{Control: s.endpoint(from), DIBs: s.dibs(nil, false)})
	case *knxnetip.SearchRequestExt:
		if dibs, ok := s.searchExt(m); ok {
			switch {
			case p.tcp != nil:
				// A search over TCP (core v2) is answered on the connection.
				p.tcp.write(&knxnetip.SearchResponse{Extended: true, Control: knxnetip.TCPHPAI(), DIBs: dibs})
			case m.Discovery.Protocol == knxnetip.IPv4UDP:
				s.write(reply(m.Discovery, from), &knxnetip.SearchResponse{Extended: true, Control: s.endpoint(from), DIBs: dibs})
			}
		}
	case *knxnetip.DescriptionRequest:
		s.reply(p, m.Control, &knxnetip.DescriptionResponse{DIBs: s.dibs(nil, false)})
	case *knxnetip.ConnectRequest:
		s.onConnect(p, m)
	case *knxnetip.ConnectionStateRequest:
		st := knxnetip.StatusConnectionID
		if c := s.conn(m.Channel); c != nil && c.from(p) {
			c.mu.Lock()
			c.lastSeen = time.Now()
			c.mu.Unlock()
			st = knxnetip.StatusNoError
		}
		s.reply(p, m.Control, &knxnetip.ConnectionStateResponse{Channel: m.Channel, Status: st})
	case *knxnetip.DisconnectRequest:
		c := s.conn(m.Channel)
		if c == nil || !c.from(p) {
			s.reply(p, m.Control, &knxnetip.DisconnectResponse{Channel: m.Channel, Status: knxnetip.StatusConnectionID})
			return
		}
		// Remove the connection first: once the client has the response,
		// the channel is gone.
		s.disconnect(c, false, ReasonClientDisconnect, nil)
		s.reply(p, m.Control, &knxnetip.DisconnectResponse{Channel: m.Channel, Status: knxnetip.StatusNoError})
	case *knxnetip.DisconnectResponse:
		// The answer to our own DISCONNECT_REQUEST; the connection is gone.
	case *knxnetip.TunnellingRequest:
		if c := s.conn(m.Channel); c != nil && c.from(p) && c.kind != KindDeviceManagement {
			c.onRequest(p, m)
		} else {
			s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(from), "unknown_channel")
		}
	case *knxnetip.TunnellingAck:
		if c := s.conn(m.Channel); c != nil && c.from(p) {
			offerSeq(c.ackCh, ack{seq: m.Seq, status: m.Status})
		}
	case *knxnetip.DeviceConfigurationRequest:
		if c := s.conn(m.Channel); c != nil && c.from(p) && c.kind == KindDeviceManagement {
			c.onDeviceConfiguration(p, m)
		} else {
			s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(from), "unknown_channel")
		}
	case *knxnetip.DeviceConfigurationAck:
		if c := s.conn(m.Channel); c != nil && c.from(p) {
			offerSeq(c.ackCh, ack{seq: m.Seq, status: m.Status})
		}
	case *knxnetip.TunnellingFeature:
		if c := s.conn(m.Channel); c != nil && c.from(p) && c.kind != KindDeviceManagement {
			c.onFeature(p, m)
		}
	case *knxnetip.RoutingIndication:
		if !s.o.routing || m.SystemBroadcast {
			return
		}
		f, err := cemi.Parse(m.CEMI)
		if err != nil {
			s.o.metrics.OnDecodeError(net.UDPAddrFromAddrPort(from), err)
			return
		}
		if ld, ok := f.(*cemi.LData); ok && ld.MsgCode == cemi.LDataInd {
			s.routed(p, ld)
		}
	case *knxnetip.RoutingBusy:
		// Without routing the controller is nil and nothing is paused.
		s.flow.Busy(time.Duration(m.WaitTime) * time.Millisecond)
		s.o.logger.Debugf("server: %s from %s (wait %d ms)", m.Service(), from, m.WaitTime)
	case *knxnetip.RoutingLostMessage:
		s.o.logger.Debugf("server: %s from %s", m.Service(), from)
	default:
		s.o.logger.Debugf("server: ignore %s from %s", m.Service(), from)
	}
}

// families returns the supported service families: core v2 (extended
// search, TCP) and tunnelling v2 (TCP, feature services) when TCP is on,
// v1 otherwise; device management v1.
func (s *Server) families() knxnetip.ServiceFamilies {
	v := uint8(1)
	if s.o.tcp {
		v = 2
	}
	f := knxnetip.ServiceFamilies{Families: []knxnetip.ServiceFamily{
		{ID: knxnetip.FamilyCore, Version: v},
		{ID: knxnetip.FamilyDeviceManagement, Version: 1},
		{ID: knxnetip.FamilyTunnelling, Version: v},
	}}
	if s.o.routing {
		f.Families = append(f.Families, knxnetip.ServiceFamily{ID: knxnetip.FamilyRouting, Version: 1})
	}
	if s.secured() {
		f.Families = append(f.Families, knxnetip.ServiceFamily{ID: knxnetip.FamilySecurity, Version: 1})
	}
	return f
}

// securedFamilies is the SECURED_SERVICE_FAMILIES DIB: the services that
// need KNX IP Secure.
func (s *Server) securedFamilies() knxnetip.ServiceFamilies {
	f := knxnetip.ServiceFamilies{Secured: true}
	if s.o.secure != nil {
		f.Families = append(f.Families, knxnetip.ServiceFamily{ID: knxnetip.FamilyDeviceManagement, Version: 1},
			knxnetip.ServiceFamily{ID: knxnetip.FamilyTunnelling, Version: 1})
	}
	if s.o.routing && s.o.secureRouting != nil {
		f.Families = append(f.Families, knxnetip.ServiceFamily{ID: knxnetip.FamilyRouting, Version: 1})
	}
	return f
}

// secured reports a server with any KNX IP Secure service.
func (s *Server) secured() bool {
	return s.o.secure != nil || (s.o.routing && s.o.secureRouting != nil)
}

func (s *Server) deviceInfo() knxnetip.DeviceInfo {
	d := knxnetip.DeviceInfo{Medium: knxnetip.MediumIP, Address: s.o.address, Serial: s.o.serial, MAC: s.o.mac, Name: s.friendlyName(), Multicast: netip.IPv4Unspecified()}
	if s.o.routing {
		d.Multicast = s.group.Addr()
	}
	if s.o.progMode {
		d.Status = 1
	}
	return d
}

// dibs returns the description blocks of types (nil: device info and
// supported services; extended adds the extended device info).
func (s *Server) dibs(types []knxnetip.DIBType, extended bool) knxnetip.DIBs {
	if types == nil {
		ds := knxnetip.DIBs{s.deviceInfo(), s.families()}
		if extended {
			ds = append(ds, knxnetip.ExtendedDeviceInfo{MaxAPDU: 254})
		}
		if s.secured() {
			ds = append(ds, s.securedFamilies())
		}
		return ds
	}
	var ds knxnetip.DIBs
	for _, t := range types {
		switch t {
		case knxnetip.DIBDeviceInfo:
			ds = append(ds, s.deviceInfo())
		case knxnetip.DIBSupportedServices:
			ds = append(ds, s.families())
		case knxnetip.DIBExtendedDeviceInfo:
			ds = append(ds, knxnetip.ExtendedDeviceInfo{MaxAPDU: 254})
		case knxnetip.DIBKNXAddresses:
			as := append([]knx.IndividualAddress{s.o.address}, s.o.tunnels...)
			// The DIB length is one octet: the addresses that fit.
			ds = append(ds, knxnetip.KNXAddresses{Addresses: as[:min(len(as), maxDIBAddresses)]})
		case knxnetip.DIBTunnellingInfo:
			ds = append(ds, s.tunnellingInfo())
		case knxnetip.DIBSecuredServices:
			if s.secured() {
				ds = append(ds, s.securedFamilies())
			}
		default:
			// Not offered by this server: IP configuration, manufacturer
			// data.
		}
	}
	return ds
}

// Entries that fit in a DIB, whose length is one octet: KNX_ADDRESSES
// has 2 octets of header and 2 per address, TUNNELLING_INFO 4 octets of
// header and 4 per slot.
const (
	maxDIBAddresses = (0xFF - 2) / 2
	maxDIBSlots     = (0xFF - 4) / 4
)

func (s *Server) tunnellingInfo() knxnetip.TunnellingInfo {
	s.mu.Lock()
	used := map[knx.IndividualAddress]bool{}
	for _, c := range s.conns {
		used[c.addr] = true
	}
	s.mu.Unlock()
	t := knxnetip.TunnellingInfo{MaxAPDU: 254}
	// The DIB length is one octet: the slots that fit.
	for _, a := range s.o.tunnels[:min(len(s.o.tunnels), maxDIBSlots)] {
		st := uint16(0x04 | 0x02) // usable, authorised
		if !used[a] {
			st |= 0x01
		}
		t.Slots = append(t.Slots, knxnetip.TunnelSlot{Address: a, Status: st})
	}
	return t
}

// searchExt applies the search parameters of an extended search; ok is
// false when the server must not answer. A DIB type requested more than
// once is answered once.
func (s *Server) searchExt(m *knxnetip.SearchRequestExt) (knxnetip.DIBs, bool) {
	var types []knxnetip.DIBType
	var seen [256]bool
	for _, p := range m.Params {
		switch p.Type {
		case knxnetip.SRPProgrammingMode:
			if !s.o.progMode {
				return nil, false
			}
		case knxnetip.SRPMACAddress:
			if len(p.Data) != 6 || [6]byte(p.Data) != s.o.mac {
				return nil, false
			}
		case knxnetip.SRPService:
			if len(p.Data) != 2 {
				return nil, false
			}
			v, ok := s.families().Version(knxnetip.ServiceFamilyID(p.Data[0]))
			if !ok || v < p.Data[1] {
				return nil, false
			}
		case knxnetip.SRPRequestDIBs:
			for _, t := range p.Data {
				if t != 0 && !seen[t] {
					seen[t] = true
					types = append(types, knxnetip.DIBType(t))
				}
			}
		default:
			if p.Mandatory {
				return nil, false
			}
		}
	}
	if types != nil {
		// The device information and supported families are always
		// included.
		ds := s.dibs([]knxnetip.DIBType{knxnetip.DIBDeviceInfo, knxnetip.DIBSupportedServices}, false)
		var rest []knxnetip.DIBType
		for _, t := range types {
			if t != knxnetip.DIBDeviceInfo && t != knxnetip.DIBSupportedServices {
				rest = append(rest, t)
			}
		}
		return append(ds, s.dibs(rest, false)...), true
	}
	return s.dibs(nil, true), true
}

func (s *Server) conn(ch uint8) *tconn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[ch]
}

// maxDevMgmt bounds the device management connections.
const maxDevMgmt = 4

// maxConnectDecisions bounds the CONNECT_REQUESTs over UDP whose
// ConnectAuthorizer runs at the same time.
const maxConnectDecisions = 8

// connectDecisionTimeout is the deadline of a ConnectAuthorizer:
// CONNECT_REQUEST_TIMEOUT, after which the client no longer waits for the
// CONNECT_RESPONSE. A variable for the tests.
var connectDecisionTimeout = 10 * time.Second

// errConnectDecisionsBusy refuses a CONNECT_REQUEST over UDP while
// maxConnectDecisions others are decided.
var errConnectDecisionsBusy = fmt.Errorf("server: %d connect decisions in progress", maxConnectDecisions)

// connectRefusal returns the event of a refused CONNECT_REQUEST from p and
// a function that answers with a status and reports it.
func (s *Server) connectRefusal(p peer, m *knxnetip.ConnectRequest) (*Event, func(knxnetip.Status)) {
	user, authed := p.secured()
	ev := &Event{Kind: EventConnectRefused, Session: p.session(), Remote: p.addr, TCP: p.tcp != nil, Secure: authed, User: user}
	return ev, func(st knxnetip.Status) {
		s.reply(p, m.Control, &knxnetip.ConnectResponse{Status: st})
		ev.Status = st
		s.emit(*ev)
	}
}

func (s *Server) onConnect(p peer, m *knxnetip.ConnectRequest) {
	from := p.addr
	user, authed := p.secured()
	ev, refuse := s.connectRefusal(p, m)
	// UDP HPAIs over UDP, TCP HPAIs over TCP.
	want := knxnetip.IPv4UDP
	if p.tcp != nil {
		want = knxnetip.IPv4TCP
	}
	if m.Control.Protocol != want || m.Data.Protocol != want {
		refuse(knxnetip.StatusHostProtocolType)
		return
	}
	if s.o.secure != nil && !authed {
		refuse(knxnetip.StatusConnectionType)
		return
	}
	var kind ConnectionKind
	switch {
	case m.CRI.Type == knxnetip.DeviceManagementConnection:
		kind = KindDeviceManagement
	case m.CRI.Type != knxnetip.TunnelConnection:
		refuse(knxnetip.StatusConnectionType)
		return
	case m.CRI.Layer == knxnetip.TunnelLinkLayer:
		kind = KindTunnel
	case m.CRI.Layer == knxnetip.TunnelBusmonitor:
		kind = KindBusmonitor
	default:
		refuse(knxnetip.StatusTunnellingLayer)
		return
	}
	if s.o.secure != nil && kind == KindDeviceManagement && user != 1 {
		// Device management is for the management user (user 1), as
		// Calimero's secure server has it.
		refuse(knxnetip.StatusConnectionType)
		return
	}
	ev.ConnectionKind = kind
	req := ConnectRequest{Kind: kind, Remote: from, TCP: p.tcp != nil, Secure: authed, User: user, Session: ev.Session}
	if m.CRI.HasAddress {
		req.Address = m.CRI.Address
	}
	if s.o.connectAuth == nil || p.tcp != nil {
		// No decision, or one on the TCP connection's own goroutine.
		s.decideConnect(p, m, req, func() {})
		return
	}
	// Over UDP the decision runs on a goroutine of its own, so that the
	// read loop goes on serving every other client meanwhile; at most
	// maxConnectDecisions at a time, and a source's share of them.
	src := sourceOf(from)
	s.mu.Lock()
	var busy error
	switch n := s.decidingBy[src]; {
	case s.deciding >= maxConnectDecisions:
		busy = errConnectDecisionsBusy
	case n >= shareOf(maxConnectDecisions):
		busy = fmt.Errorf("server: %d connect decisions in progress from %s", n, src)
	default:
		s.deciding++
		s.decidingBy[src]++
		s.wg.Add(1)
	}
	s.mu.Unlock()
	if busy != nil {
		ev.Err = busy
		s.o.logger.Debugf("server: connect from %s refused: %v", from, ev.Err)
		refuse(knxnetip.StatusNoMoreConnections)
		return
	}
	go func() {
		defer s.wg.Done()
		// The places are given back when the ConnectAuthorizer returns,
		// before the answer: a client that opens its next connection once
		// it has the answer finds its source's place free.
		var once sync.Once
		release := func() {
			once.Do(func() {
				s.mu.Lock()
				s.deciding--
				if s.decidingBy[src]--; s.decidingBy[src] <= 0 {
					delete(s.decidingBy, src)
				}
				s.mu.Unlock()
			})
		}
		defer release()
		s.decideConnect(p, m, req, release)
	}()
}

// decideConnect asks the ConnectAuthorizer about the CONNECT_REQUEST m of
// p, whose server checks passed, and opens the connection it allows. It
// calls decided when the decision has returned, before it answers.
func (s *Server) decideConnect(p peer, m *knxnetip.ConnectRequest, req ConnectRequest, decided func()) {
	from := p.addr
	ctrl := reply(m.Control, from)
	if p.tcp != nil {
		ctrl = p.addr
	}
	user, authed := req.User, req.Secure
	kind := req.Kind
	ev, refuse := s.connectRefusal(p, m)
	ev.ConnectionKind = kind
	err := s.authorizeConnect(p, req)
	decided()
	if err != nil {
		ev.Err = err
		if errors.Is(err, ErrDecisionEnded) || errors.Is(err, errConnectDecisionLate) {
			// The server or the client's transport is gone, or the client
			// no longer waits: no answer.
			s.emit(*ev)
			return
		}
		s.o.logger.Debugf("server: connect from %s refused: %v", from, err)
		refuse(connectStatus(err))
		return
	}
	data := reply(m.Data, from)
	if p.tcp != nil {
		data = p.addr
	}
	dataHPAI := s.dataEndpoint(m, from)
	if p.tcp != nil {
		dataHPAI = knxnetip.TCPHPAI()
	}
	crd := func(c *tconn) knxnetip.CRD {
		if c.kind == KindDeviceManagement {
			return knxnetip.CRD{Type: knxnetip.DeviceManagementConnection}
		}
		return knxnetip.CRD{Type: knxnetip.TunnelConnection, Address: c.addr}
	}

	s.mu.Lock()
	if s.closed || (p.us != nil && s.usessions[p.us.id] != p.us) {
		// The server closed, or the secure session ended, while the
		// request was decided: no answer.
		s.mu.Unlock()
		if s.o.connectAuth != nil {
			ev.Err = ErrDecisionEnded
			s.emit(*ev)
		}
		return
	}
	// A CONNECT_REQUEST from the endpoints of an existing connection (a
	// client whose response was lost, or one that reconnects from the same
	// socket without a DISCONNECT_REQUEST, as knxd does) starts a new
	// connection: it keeps the channel and the individual address, but its
	// sequence counters start at 0 and the old send queue is dropped, as
	// the client's own counters start at 0.
	for _, old := range s.conns {
		if old.kind == kind && old.ctrl == ctrl && old.data == data && old.tcp == p.tcp && old.us == p.us {
			c := s.newConn(kind, old.channel, old.addr, ctrl, data, p)
			s.conns[old.channel] = c
			s.mu.Unlock()
			old.end()
			s.o.metrics.OnDisconnect(net.UDPAddrFromAddrPort(old.ctrl), old.channel, errReplacedConn)
			gone := s.connEvent(EventDisconnected, old)
			gone.Reason, gone.Err = ReasonReplaced, errReplacedConn
			s.emit(gone)
			s.reply(p, m.Control, &knxnetip.ConnectResponse{Channel: c.channel, Data: dataHPAI, CRD: crd(c)})
			s.o.metrics.OnConnect(net.UDPAddrFromAddrPort(ctrl), c.channel)
			s.emit(s.connEvent(EventConnected, c))
			s.o.logger.Infof("server: channel %d reconnected from %s: sequence counters reset", c.channel, ctrl)
			s.wg.Add(1)
			go s.worker(fmt.Sprintf("sender of channel %d", c.channel), c.sender)
			return
		}
	}
	used := map[knx.IndividualAddress]bool{}
	devmgmt := 0
	for _, c := range s.conns {
		if c.kind == KindDeviceManagement {
			devmgmt++
		} else {
			used[c.addr] = true
		}
	}
	// Busmonitor and link layer tunnelling exclude each other on a
	// subnetwork (as Calimero cites the standard), unless the server is a
	// simulator that monitors its own clients (WithConcurrentBusmonitor).
	if !s.o.concurrentBusmon {
		monitors, links := 0, 0
		for _, c := range s.conns {
			switch c.kind {
			case KindBusmonitor:
				monitors++
			case KindTunnel:
				links++
			case KindDeviceManagement:
			}
		}
		if (kind == KindBusmonitor && links > 0) || (kind == KindTunnel && monitors > 0) {
			s.mu.Unlock()
			refuse(knxnetip.StatusNoMoreConnections)
			return
		}
	}
	var addr knx.IndividualAddress
	if kind == KindDeviceManagement {
		if devmgmt >= maxDevMgmt {
			s.mu.Unlock()
			refuse(knxnetip.StatusNoMoreConnections)
			return
		}
	} else {
		found := false
		if bound := s.secureAddress(user, authed); bound != 0 {
			// A secure user tunnels with its own address.
			switch {
			case m.CRI.HasAddress && m.CRI.Address != bound:
				s.mu.Unlock()
				refuse(knxnetip.StatusAuthorisationError)
				return
			case used[bound]:
				s.mu.Unlock()
				refuse(knxnetip.StatusConnectionInUse)
				return
			}
			addr, found = bound, true
		} else if m.CRI.HasAddress {
			ours := false
			for _, a := range s.o.tunnels {
				ours = ours || a == m.CRI.Address
			}
			switch {
			case !ours:
				s.mu.Unlock()
				refuse(knxnetip.StatusNoTunnellingAddress)
				return
			case used[m.CRI.Address]:
				s.mu.Unlock()
				refuse(knxnetip.StatusConnectionInUse)
				return
			}
			addr, found = m.CRI.Address, true
		} else {
			for _, a := range s.o.tunnels {
				if !used[a] {
					addr, found = a, true
					break
				}
			}
		}
		if !found {
			s.mu.Unlock()
			refuse(knxnetip.StatusNoMoreConnections)
			return
		}
	}
	// A free channel: never one of a live connection.
	ch, free := s.next, false
	for range 256 {
		ch++
		if _, taken := s.conns[ch]; ch != 0 && !taken {
			free = true
			break
		}
	}
	if !free {
		s.mu.Unlock()
		refuse(knxnetip.StatusNoMoreConnections)
		return
	}
	s.next = ch
	c := s.newConn(kind, ch, addr, ctrl, data, p)
	s.conns[ch] = c
	s.mu.Unlock()

	s.reply(p, m.Control, &knxnetip.ConnectResponse{Channel: ch, Data: dataHPAI, CRD: crd(c)})
	s.o.metrics.OnConnect(net.UDPAddrFromAddrPort(ctrl), ch)
	s.emit(s.connEvent(EventConnected, c))
	transport := "udp"
	if p.tcp != nil {
		transport = "tcp"
	}
	s.o.logger.Infof("server: channel %d (%s, %s) connected from %s as %s", ch, kind, transport, ctrl, addr)
	s.wg.Add(1)
	go s.worker(fmt.Sprintf("sender of channel %d", ch), c.sender)
}

// newConn returns the state of a new connection, sequence counters at 0,
// with the next connection identifier; s.mu is held.
func (s *Server) newConn(kind ConnectionKind, ch uint8, addr knx.IndividualAddress, ctrl, data netip.AddrPort, p peer) *tconn {
	s.lastID++
	user, authed := p.secured()
	c := &tconn{s: s, kind: kind, id: s.lastID, channel: ch, addr: addr, ctrl: ctrl, data: data, remote: p.addr, tcp: p.tcp, us: p.us, secure: authed, user: user,
		lastSeen: time.Now(), queue: make(chan out, s.o.queueSize), ackCh: make(chan ack, 1), done: make(chan struct{}), lane: &lane{src: sourceOf(p.addr)}}
	c.ctx, c.cancel = context.WithCancel(s.ctx)
	return c
}

// errReplacedConn is the cause of a connection that a CONNECT_REQUEST
// from its endpoints replaced (ReasonReplaced).
var errReplacedConn = errors.New("replaced by a new connection request from the same endpoints")

// secureAddress returns the tunnelling address bound to an
// authenticated secure user, 0 for none.
func (s *Server) secureAddress(user uint8, authed bool) knx.IndividualAddress {
	if s.o.secure == nil || !authed {
		return 0
	}
	return s.o.secure.users[user].Address
}

// disconnect removes a connection for reason; notify sends
// DISCONNECT_REQUEST to the client. It reports whether it removed it: a
// connection removed before is not reported again.
func (s *Server) disconnect(c *tconn, notify bool, reason Reason, cause error) bool {
	s.mu.Lock()
	if s.conns[c.channel] != c {
		s.mu.Unlock()
		return false
	}
	delete(s.conns, c.channel)
	s.mu.Unlock()
	c.end()
	// Record the disconnection before telling the client, so that
	// metrics never lag behind what the client sees.
	s.o.metrics.OnDisconnect(net.UDPAddrFromAddrPort(c.ctrl), c.channel, cause)
	e := s.connEvent(EventDisconnected, c)
	e.Reason, e.Err = reason, cause
	s.emit(e)
	if notify {
		switch {
		case c.tcp != nil:
			c.tcp.write(&knxnetip.DisconnectRequest{Channel: c.channel, Control: knxnetip.TCPHPAI()})
		case c.us != nil:
			// A connection of a secure session over UDP: in the session.
			s.writeSession(c.us, c.ctrl, &knxnetip.DisconnectRequest{Channel: c.channel, Control: s.endpoint(c.ctrl)})
		default:
			s.write(c.ctrl, &knxnetip.DisconnectRequest{Channel: c.channel, Control: s.endpoint(c.ctrl)})
		}
	}
	s.o.logger.Infof("server: channel %d disconnected (%s: %v)", c.channel, reason, cause)
	return true
}

// janitor closes connections without heartbeat. It runs under worker.
func (s *Server) janitor() {
	tick := max(min(min(s.o.aliveTime, s.o.sessionTimeout, s.o.authTimeout)/10, time.Second),
		// NewTicker panics on 0
		time.Millisecond)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-s.closing:
			return
		case <-t.C:
		}
		s.mu.Lock()
		var stale []*tconn
		for _, c := range s.conns {
			c.mu.Lock()
			if time.Since(c.lastSeen) > s.o.aliveTime {
				stale = append(stale, c)
			}
			c.mu.Unlock()
		}
		s.mu.Unlock()
		for _, c := range stale {
			s.disconnect(c, true, ReasonHeartbeat, fmt.Errorf("%w: no heartbeat for %v", knx.ErrConnectionLost, s.o.aliveTime))
		}
		s.expireSessions()
		// The own device's transport layer: unacknowledged answers, which
		// the server's own lane distributes (the janitor runs no code of
		// the application).
		for _, f := range s.mgmt.Repeat(time.Now()) {
			s.repeated(f)
		}
	}
}

// Send puts a telegram on the virtual network as the server: it reaches
// every tunnelling client, the devices and, with routing, the multicast
// group. A zero source is replaced by the server's address; the message
// code becomes L_Data.ind. After Close it returns knx.ErrClosed and
// distributes nothing; so do GroupWrite and Transmit.
func (s *Server) Send(f *cemi.LData) error {
	if err := s.closedErr(); err != nil {
		return err
	}
	if _, err := f.AppendTo(nil); err != nil {
		return err
	}
	f = f.Clone()
	f.MsgCode = cemi.LDataInd
	if f.Source == 0 {
		f.Source = s.o.address
	}
	s.distribute(Telegram{Origin: FromServer, Frame: f}, nil, true)
	return nil
}

// GroupWrite sends A_GroupValue_Write of v to g as the server.
func (s *Server) GroupWrite(g knx.GroupAddress, v apdu.GroupValue) error {
	tpdu, err := apdu.GroupValueWrite(v)
	if err != nil {
		return err
	}
	return s.Send(cemi.NewGroupFrame(cemi.LDataInd, s.o.address, g, knx.PriorityLow, tpdu))
}

// Transmit sets a device's group object to v and, if the object has the C
// and T flags, sends the A_GroupValue_Write as that device.
func (s *Server) Transmit(d *device.Device, o *device.GroupObject, v any) error {
	if err := s.closedErr(); err != nil {
		return err // the object keeps its value
	}
	f, err := d.Transmit(o, v)
	if err != nil || f == nil {
		return err
	}
	s.distribute(Telegram{Origin: FromDevice, Frame: f}, nil, true)
	return nil
}

// closedErr returns an error matching knx.ErrClosed once Close has
// begun.
func (s *Server) closedErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("server: send: %w", knx.ErrClosed)
	}
	return nil
}

// distribute delivers a telegram to everyone but its origin connection.
// With app, it is also given to the taps and the virtual devices: on a
// goroutine that may run code of the application (a lane, a TCP
// connection's, the caller of Send); without, on one that must not (the
// UDP read loop, the janitor), when there was none to run.
func (s *Server) distribute(t Telegram, origin *tconn, app bool) {
	f := t.Frame
	s.mu.Lock()
	targets := make([]*tconn, 0, len(s.conns))
	for _, c := range s.conns {
		if c != origin {
			targets = append(targets, c)
		}
	}
	var devices []*device.Device
	var taps []func(Telegram)
	if app {
		devices = append(devices, s.devices...)
		taps = make([]func(Telegram), 0, len(s.taps))
		for _, tap := range s.taps {
			taps = append(taps, tap)
		}
	}
	s.mu.Unlock()

	// The application's code runs with no lock held; a call that does
	// not return normally is logged and the telegram goes on. Close
	// ends the waits for it (s.abandon), and a call it abandons is
	// counted.
	for _, tap := range taps {
		tc := t
		tc.Frame = f.Clone()
		fail, _ := guard.RunUntil("server.Subscribe", s.abandon, &s.calls, func() { tap(tc) })
		guard.Report(s.o.logger, fail)
	}
	ind := f
	if f.MsgCode != cemi.LDataInd {
		ind = f.Clone()
		ind.MsgCode = cemi.LDataInd
	}
	b, err := cemi.Marshal(ind)
	if err != nil {
		return
	}
	var busmon []byte
	for _, c := range targets {
		switch c.kind {
		case KindTunnel:
			c.enqueue(out{cemi: b})
		case KindBusmonitor:
			if busmon == nil {
				// The frame as it came: a request is a first
				// transmission on the bus, an indication may be a
				// repetition.
				busmon = s.busmonitorFrame(f)
			}
			if busmon != nil {
				c.enqueue(out{cemi: busmon})
			}
		case KindDeviceManagement:
			// Device management connections carry no telegrams.
		}
	}
	if s.o.routing && t.Origin != FromRouting && ind.HopCount() > 0 {
		select {
		case s.routeQ <- b:
		default:
			// The queue is full: the rate or a ROUTING_BUSY holds it.
			s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(s.group), "routing_rate")
		}
	}
	for _, d := range devices {
		// Handle calls the device's OnChange handler. The closure takes a
		// copy of ind: capturing ind itself would move it to the heap for
		// every telegram, devices or none.
		var resps []*cemi.LData
		in := ind
		fail, abandoned := guard.RunUntil("device.Device.Handle", s.abandon, &s.calls, func() { resps = d.Handle(in) })
		if abandoned {
			continue
		}
		guard.Report(s.o.logger, fail)
		for _, resp := range resps {
			s.distribute(Telegram{Origin: FromDevice, Frame: resp}, nil, app)
		}
	}
	// Remote device management of the server's own device.
	for _, resp := range s.mgmt.Handle(ind) {
		s.distribute(Telegram{Origin: FromServer, Frame: resp}, nil, app)
	}
}

// friendlyName returns the server's friendly name.
func (s *Server) friendlyName() string {
	s.nameMu.Lock()
	defer s.nameMu.Unlock()
	return s.name
}
