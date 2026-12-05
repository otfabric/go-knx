// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/internal/guard"
	"github.com/otfabric/go-knx/knxnetip"
)

// ConnectionKind is the kind of a KNXnet/IP connection.
type ConnectionKind int

// Kinds of connections.
const (
	// KindTunnel is a tunnelling connection on the link layer.
	KindTunnel ConnectionKind = iota
	// KindBusmonitor is a tunnelling connection on the busmonitor layer.
	KindBusmonitor
	// KindDeviceManagement is a device management connection: local
	// property access to the server's interface objects.
	KindDeviceManagement
)

func (k ConnectionKind) String() string {
	switch k {
	case KindTunnel:
		return "tunnel"
	case KindBusmonitor:
		return "busmonitor"
	case KindDeviceManagement:
		return "device management"
	default:
		return fmt.Sprintf("ConnectionKind(%d)", int(k))
	}
}

// Errors of the server's decision points. Neither is returned by a call:
// they are the Err of an [Event] that reports a refusal.
var (
	// ErrDecisionEnded is the refusal of a decision that allowed after
	// an event that ends it: the server closed, or the connection, TCP
	// connection or secure session the request came in ended while the
	// decision ran. It matches knx.ErrClosed.
	ErrDecisionEnded = fmt.Errorf("server: the decision returned after its connection or the server ended: %w", knx.ErrClosed)
	// ErrDecisionFailed is the refusal of a decision that panicked or
	// called runtime.Goexit; the error that wraps it names which.
	ErrDecisionFailed = errors.New("server: the decision did not return normally")
	// ErrForeignSource is the refusal of a telegram of a secure tunnel
	// whose source is not the tunnel's individual address.
	ErrForeignSource = errors.New("server: the telegram's source is not the tunnel's address")
)

// ConnectRequest describes a CONNECT_REQUEST to a [ConnectAuthorizer]. It
// is a description: changing it changes nothing the server does.
type ConnectRequest struct {
	// Kind is the connection the client asks for.
	Kind ConnectionKind
	// Remote is where the request came from: the peer of the TCP
	// connection, or the source of the UDP datagram. It is a network
	// address, not authenticated; a UDP source can be forged.
	Remote netip.AddrPort
	// TCP is set for a request over TCP.
	TCP bool
	// Secure is set for a request in an authenticated KNX IP Secure
	// session. User is then the session's user, verified by the session's
	// authentication with the user's password key; Session is the
	// session's identifier. Without Secure both are 0.
	Secure  bool
	User    uint8
	Session uint16
	// Address is the individual address the client asked for in an
	// extended CRI, 0 for none. Claimed by the client; the server checks
	// it against its tunnelling addresses after the decision.
	Address knx.IndividualAddress
}

// ConnectAuthorizer decides a CONNECT_REQUEST (WithConnectAuthorizer):
// nil allows it, any error refuses it.
type ConnectAuthorizer func(ctx context.Context, req ConnectRequest) error

// TelegramRequest describes a telegram to a [TelegramAuthorizer]. It is a
// description: changing it, its Frame included, changes nothing the
// server does.
type TelegramRequest struct {
	// Origin is FromTunnel (a tunnelling client sent it) or FromRouting
	// (a routing indication from the multicast group).
	Origin Origin
	// Conn and Channel identify the tunnelling connection (FromTunnel);
	// both are 0 for routing.
	Conn    uint64
	Channel uint8
	// Remote is the peer of the TCP connection or the source of the UDP
	// datagram: a network address, not authenticated.
	Remote netip.AddrPort
	// Secure is set for a telegram that came over KNX IP Secure: in an
	// authenticated session (User is its verified user) or, for routing,
	// in a SECURE_WRAPPER authenticated with the backbone key (User 0).
	Secure bool
	User   uint8
	// Frame is a copy of the telegram (L_Data.req from a tunnel,
	// L_Data.ind from routing), with the values it writes. Its source is
	// claimed by the sender, except on a secure tunnel, where the server
	// has checked that it is the tunnel's address; a zero source of a
	// tunnel is already replaced by the tunnel's address.
	Frame *cemi.LData
}

// TelegramAuthorizer decides a telegram before it reaches the virtual
// network (WithTelegramAuthorizer): nil allows it, any error refuses it.
type TelegramAuthorizer func(ctx context.Context, req TelegramRequest) error

// EventKind is the kind of an [Event].
type EventKind int

// Kinds of events.
const (
	// EventConnected: a connection was opened; the CONNECT_RESPONSE with
	// E_NO_ERROR was handed to the transport.
	EventConnected EventKind = iota + 1
	// EventConnectRefused: a CONNECT_REQUEST was refused. Status is the
	// status of the CONNECT_RESPONSE sent, 0 when none was sent (the
	// server closed). Err is the refusal of the ConnectAuthorizer
	// (ErrDecisionFailed, ErrDecisionEnded or its own error), nil when
	// the server refused on its own (Status says why).
	EventConnectRefused
	// EventDisconnected: a connection ended; Reason says why, Err is the
	// cause where there is one. The connection is removed: frames on its
	// channel are no longer taken.
	EventDisconnected
	// EventAuthenticated: a KNX IP Secure session authenticated User.
	EventAuthenticated
	// EventAuthenticationFailed: a SESSION_AUTHENTICATE did not verify;
	// User is the user it claimed. The session stays unauthenticated.
	EventAuthenticationFailed
	// EventSessionRefused: a SESSION_REQUEST over UDP was not answered
	// because every session was taken by an authenticated one.
	EventSessionRefused
	// EventSessionEnded: a KNX IP Secure session ended, with its TCP
	// connection or, over UDP, by the client, a timeout or a newer
	// session that replaced it before it authenticated. Err says why.
	EventSessionEnded
	// EventTCPRefused: a TCP connection was closed as soon as it was
	// accepted, because every TCP slot was taken.
	EventTCPRefused
	// EventTelegramAllowed: the TelegramAuthorizer allowed a telegram;
	// it is distributed next. Reported only with a TelegramAuthorizer.
	EventTelegramAllowed
	// EventTelegramRefused: a telegram was refused and not distributed:
	// by the TelegramAuthorizer (Err is its refusal, ErrDecisionFailed or
	// ErrDecisionEnded) or, on a secure tunnel, because its source was
	// not the tunnel's address (ErrForeignSource). A tunnel's client gets
	// a negative L_Data.con; a routing indication is discarded.
	EventTelegramRefused
)

func (k EventKind) String() string {
	switch k {
	case EventConnected:
		return "connected"
	case EventConnectRefused:
		return "connect refused"
	case EventDisconnected:
		return "disconnected"
	case EventAuthenticated:
		return "authenticated"
	case EventAuthenticationFailed:
		return "authentication failed"
	case EventSessionRefused:
		return "session refused"
	case EventSessionEnded:
		return "session ended"
	case EventTCPRefused:
		return "tcp refused"
	case EventTelegramAllowed:
		return "telegram allowed"
	case EventTelegramRefused:
		return "telegram refused"
	default:
		return fmt.Sprintf("EventKind(%d)", int(k))
	}
}

// Reason is why a connection ended (EventDisconnected).
type Reason int

// Reasons a connection ends.
const (
	// ReasonClientDisconnect: the client sent DISCONNECT_REQUEST.
	ReasonClientDisconnect Reason = iota + 1
	// ReasonClose: Server.Close.
	ReasonClose
	// ReasonCloseConnection: Server.CloseConnection.
	ReasonCloseConnection
	// ReasonHeartbeat: no CONNECTIONSTATE_REQUEST for the alive time.
	ReasonHeartbeat
	// ReasonNoAck: a request to the client was not acknowledged twice.
	ReasonNoAck
	// ReasonTransportClosed: its TCP connection closed, or the KNX IP
	// Secure session over UDP it was opened in ended.
	ReasonTransportClosed
	// ReasonReplaced: a CONNECT_REQUEST from the same endpoints started
	// a new connection on the channel (a client that reconnects without
	// DISCONNECT_REQUEST).
	ReasonReplaced
)

func (r Reason) String() string {
	switch r {
	case ReasonClientDisconnect:
		return "client disconnect"
	case ReasonClose:
		return "server close"
	case ReasonCloseConnection:
		return "close connection"
	case ReasonHeartbeat:
		return "heartbeat"
	case ReasonNoAck:
		return "no acknowledgement"
	case ReasonTransportClosed:
		return "transport closed"
	case ReasonReplaced:
		return "replaced"
	default:
		return fmt.Sprintf("Reason(%d)", int(r))
	}
}

// Event is a security-relevant fact of the server (WithEvents). The
// fields that do not apply to its Kind are zero.
type Event struct {
	Kind EventKind
	// Conn identifies the connection: unique for the life of the Server
	// and never reused, unlike its Channel, which a later connection
	// takes again. It is the ID of Connection and the argument of
	// CloseConnection, 0 for facts from before a connection exists. It
	// has as many values as connections: not a metric label.
	Conn           uint64
	Channel        uint8
	ConnectionKind ConnectionKind
	// Session is the identifier of the KNX IP Secure session, 0 outside
	// one. The server gives a session's identifier to a later session
	// once it has ended.
	Session uint16
	// Remote is the peer of the TCP connection or the source of the UDP
	// datagram: a network address, not authenticated.
	Remote netip.AddrPort
	TCP    bool
	// Secure and User: as in ConnectRequest and TelegramRequest. For
	// EventAuthenticationFailed, User is the user the client claimed.
	Secure bool
	User   uint8
	// Status is the status of a refused CONNECT_REQUEST.
	Status knxnetip.Status
	// Reason is why a connection ended.
	Reason Reason
	// Origin and Frame: the telegram of EventTelegramAllowed and
	// EventTelegramRefused, a copy of its own.
	Origin Origin
	Frame  *cemi.LData
	Err    error
	// LostBefore is how many events were not delivered to the hook
	// before this one because its queue was full (WithEvents): a gap,
	// also counted in Stats.EventsDropped.
	LostBefore uint64
}

// WithConnectAuthorizer sets a decision point for every CONNECT_REQUEST
// (tunnelling, busmonitor and device management, over UDP and TCP, in a
// secure session or not). The server asks it after its own checks (the
// protocol of the endpoints, the connection type and layer, on a secure
// server the authenticated session and the management user) and before
// it takes a channel and an address; it can only refuse what those
// allow. nil allows; an error refuses with a CONNECT_RESPONSE whose
// status is the one a *knxnetip.StatusError in the error carries (any
// but E_NO_ERROR), else E_AUTHORISATION_ERROR. A decision that panics or
// calls runtime.Goexit refuses (ErrDecisionFailed), and so does one that
// allows after the server closed or after the TCP connection or secure
// session of the request ended (ErrDecisionEnded). Each refusal is an
// EventConnectRefused.
//
// It runs with no lock held: over UDP on a goroutine of its own, so that
// the read loop goes on serving the other clients, at most 8 at a time
// and 1 per source (an IPv4 address, or an IPv6 /64, of the datagram: a
// UDP source can be forged, and behind NAT it is the NAT's); a
// CONNECT_REQUEST over UDP that comes while 8 are decided, or one of its
// source, is refused with E_NO_MORE_CONNECTIONS without asking. Over TCP
// it runs on the connection's own goroutine. ctx is cancelled when the server closes
// and, over TCP, when the TCP connection closes; its deadline is
// CONNECT_REQUEST_TIMEOUT (10 s) after it is called, when the client no
// longer waits for the answer. A decision that returns after its
// deadline refuses, whatever it decided, without an answer (an
// EventConnectRefused whose Err wraps context.DeadlineExceeded). While it
// runs, the request holds nothing of the server but its place among the
// 8 (over UDP) or its TCP slot. What it allows is the connection, for its
// life: the server does not ask again. The grant ends with the
// connection (EventDisconnected); CloseConnection ends it. Close cancels
// the context of the decisions that run and waits for them at most one
// second; a decision that has not returned by then is abandoned (counted
// in Server.Stats) and refuses (ErrDecisionEnded). A decision that calls
// Close refuses, and Close does not wait for it (Server.Close).
func WithConnectAuthorizer(a ConnectAuthorizer) Option {
	return func(o *options) error { o.connectAuth = a; return nil }
}

// WithTelegramAuthorizer sets a decision point for every telegram that
// reaches the virtual network from outside: each L_Data.req a tunnelling
// client sends, and with routing each routing indication from the
// multicast group. The server asks it after its own checks (sequence
// number, frame format, on a secure tunnel the source address) and
// before the telegram reaches anything: the other clients, the virtual
// devices, Subscribe, the remote management of the server's own device
// and the multicast group. The virtual devices' flags apply after it; it
// can only refuse. nil allows; an error refuses: the tunnel's client gets
// a negative L_Data.con, a routing indication is discarded. A decision
// that panics or calls runtime.Goexit refuses (ErrDecisionFailed), and
// so does one that allows after the server closed or, for a tunnel,
// after the connection ended (ErrDecisionEnded). Each decision is an
// EventTelegramAllowed or EventTelegramRefused. Telegrams of the server
// itself (Send, GroupWrite, Transmit) and of its devices are not asked.
//
// It runs with no lock held. Over UDP it runs off the read loop, which
// goes on serving every other client meanwhile: on a goroutine that takes
// the telegrams of one tunnelling connection, or of one routing sender,
// in their order. While it decides one, 4 more wait; a further L_Data.req
// gets a negative L_Data.con at once, and a further routing indication is
// discarded and counted (Metrics.OnDropped "routing_decisions"). At most
// 16 tunnelling connections and 16 routing senders are decided at the
// same time, 2 of each per source (an IPv4 address, or an IPv6 /64: a
// UDP source can be forged, and behind NAT it is the NAT's); past that a
// telegram is refused or discarded in the same way. Over TCP it runs on
// the connection's own goroutine, which reads the connection's next
// frames once it returns. ctx is cancelled when the server closes and,
// for a tunnel, when the connection ends; its deadline is 3 s after it is
// called, the wait of a client for its L_Data.con. A decision that
// returns after its deadline refuses, whatever it decided (an
// EventTelegramRefused whose Err wraps context.DeadlineExceeded). While it
// runs, the connection keeps its channel and address, the request has
// been acknowledged (TUNNELLING_ACK over UDP), and the client waits for
// the L_Data.con. It grants one telegram. Close abandons a decision as
// WithConnectAuthorizer says.
func WithTelegramAuthorizer(a TelegramAuthorizer) Option {
	return func(o *options) error { o.telegramAuth = a; return nil }
}

// WithEvents sets a hook for the server's security-relevant facts
// (Event): connections opened, refused and ended, the authentication of
// secure sessions, sessions and TCP connections refused at a limit, and
// the decisions of the decision points. While the server runs (from Start
// to the end of Close), f is called on a goroutine of the server's own,
// one event after another in the order they were established, with no
// lock held: no goroutine of the server waits for it. The events wait in
// a queue of 1024 of their own, apart from the logger's and the metrics'
// (WithLogger): log entries and metrics calls never take their place.
// When it is full, an event is dropped and counted (Server.Stats), and
// the next event delivered says how many were lost before it
// (Event.LostBefore). Close waits for the events established before it
// at most one second, then abandons the call in progress and drops the
// rest, counted. Outside Start and Close, f is called on the goroutine
// that established the fact. f gets a copy: what it changes changes
// nothing. An f that does not return normally is stopped there and logged
// at error level, and the server goes on as if it had returned. f may call
// Close, which then does not wait for f (Server.Close).
func WithEvents(f func(Event)) Option {
	return func(o *options) error { o.events = f; return nil }
}

// emit reports an event; s.mu must not be held.
func (s *Server) emit(e Event) {
	if s.o.events == nil {
		return
	}
	if !s.events.Send(e) {
		s.event(e)
	}
}

// decide runs a decision of the application: its error, or
// ErrDecisionFailed when it did not return normally.
func (s *Server) decide(name string, f func() error) error {
	var err error
	fail, abandoned := guard.RunUntil(name, s.abandon, &s.calls, func() { err = f() })
	if abandoned {
		// Close stopped waiting for it: whatever it decides refuses.
		return ErrDecisionEnded
	}
	if fail != nil {
		guard.Report(s.o.logger, fail)
		return fmt.Errorf("%w: %v", ErrDecisionFailed, fail)
	}
	return err
}

// connectStatus is the status of a CONNECT_RESPONSE that refuses with
// err.
func connectStatus(err error) knxnetip.Status {
	if st, ok := knxnetip.StatusOf(err); ok && st != knxnetip.StatusNoError {
		return st
	}
	return knxnetip.StatusAuthorisationError
}

// errConnectDecisionLate is the refusal of a connect decision that
// returned after its deadline: the client no longer waits for the answer.
var errConnectDecisionLate = fmt.Errorf("server: the connect decision returned after CONNECT_REQUEST_TIMEOUT: %w", context.DeadlineExceeded)

// authorizeConnect asks the ConnectAuthorizer, if any; nil allows. A
// decision that returns after its deadline refuses with
// errConnectDecisionLate, whatever it decided; one that allows after the
// TCP connection of p ended refuses with ErrDecisionEnded; decideConnect
// checks for the server's close and the end of a secure session over UDP
// under s.mu, where it adds the connection.
func (s *Server) authorizeConnect(p peer, req ConnectRequest) error {
	a := s.o.connectAuth
	if a == nil {
		return nil
	}
	parent := s.ctx
	if p.tcp != nil {
		parent = p.tcp.ctx
	}
	ctx, cancel := context.WithTimeout(parent, s.decisionTimeout)
	defer cancel()
	err := s.decide("server.ConnectAuthorizer", func() error { return a(ctx, req) })
	if parent.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errConnectDecisionLate
	}
	if err != nil {
		return err
	}
	if p.tcp != nil && p.tcp.ctx.Err() != nil {
		// The TCP connection's context ends with the server's too.
		return ErrDecisionEnded
	}
	return nil
}

// errTelegramDecisionLate is the refusal of a telegram decision that
// returned after its deadline.
var errTelegramDecisionLate = fmt.Errorf("server: the telegram decision returned after %v: %w", telegramDecisionTimeout, context.DeadlineExceeded)

// authorizeTelegram asks the TelegramAuthorizer, if any, about f from p
// (on connection c, nil for routing) and reports the decision; nil
// allows. A decision that allows after the server closed or c ended
// refuses with ErrDecisionEnded.
func (s *Server) authorizeTelegram(c *tconn, p peer, origin Origin, f *cemi.LData) error {
	a := s.o.telegramAuth
	if a == nil {
		return nil
	}
	user, authed := p.secured()
	req := TelegramRequest{Origin: origin, Remote: p.addr, Secure: authed, User: user, Frame: f.Clone()}
	parent := s.ctx
	e := Event{Remote: p.addr, TCP: p.tcp != nil, Secure: authed, User: user, Origin: origin, Session: p.session()}
	if c != nil {
		req.Conn, req.Channel, parent = c.id, c.channel, c.ctx
		e.Conn, e.Channel, e.ConnectionKind = c.id, c.channel, c.kind
	} else if s.rtimer != nil {
		req.Secure, e.Secure = true, true
	}
	ctx, cancel := context.WithTimeout(parent, s.telegramTimeout)
	defer cancel()
	err := s.decide("server.TelegramAuthorizer", func() error { return a(ctx, req) })
	switch {
	case parent.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		err = errTelegramDecisionLate
	case err == nil && (s.ctx.Err() != nil || (c != nil && c.ctx.Err() != nil)):
		err = ErrDecisionEnded
	}
	e.Kind, e.Frame, e.Err = EventTelegramAllowed, f.Clone(), err
	if err != nil {
		e.Kind = EventTelegramRefused
	}
	s.emit(e)
	return err
}

// connEvent returns an event of connection c.
func (s *Server) connEvent(kind EventKind, c *tconn) Event {
	e := Event{Kind: kind, Conn: c.id, Channel: c.channel, ConnectionKind: c.kind, Remote: c.remote, TCP: c.tcp != nil, Secure: c.secure, User: c.user}
	switch {
	case c.us != nil:
		e.Session = c.us.id
	case c.tcp != nil:
		e.Session = c.tcp.ss.id()
	}
	return e
}

// CloseConnection ends the connection with identifier id (Connection.ID,
// Event.Conn): the server removes it, reports it (EventDisconnected,
// ReasonCloseConnection; Metrics.OnDisconnect with a nil error) and sends
// the client a DISCONNECT_REQUEST. It is how an application ends what its
// ConnectAuthorizer granted. A connection that is not open, or ended
// before, is an error matching knx.ErrClosed. A TelegramAuthorizer
// running for the connection when it ends refuses (ErrDecisionEnded).
func (s *Server) CloseConnection(id uint64) error {
	s.mu.Lock()
	var c *tconn
	for _, x := range s.conns {
		if x.id == id {
			c = x
			break
		}
	}
	s.mu.Unlock()
	// disconnect refuses a connection that ended since it was found.
	if c == nil || !s.disconnect(c, true, ReasonCloseConnection, nil) {
		return fmt.Errorf("server: connection %d: %w", id, knx.ErrClosed)
	}
	return nil
}
