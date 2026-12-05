// SPDX-License-Identifier: MIT

package tunnel

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/guard"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/secure"
)

// Timing constants of KNXnet/IP tunnelling (KNX Standard 3/8/4).
const (
	// DefaultRequestTimeout is TUNNELLING_REQUEST_TIMEOUT: the wait for a
	// TUNNELLING_ACK before the request is repeated once.
	DefaultRequestTimeout = 1 * time.Second
	// DefaultConnectTimeout is CONNECT_REQUEST_TIMEOUT.
	DefaultConnectTimeout = 10 * time.Second
	// DefaultHeartbeatInterval is how often a CONNECTIONSTATE_REQUEST is
	// sent; servers drop a connection after CONNECTION_ALIVE_TIME
	// (120 s) without one.
	DefaultHeartbeatInterval = 60 * time.Second
	// DefaultHeartbeatTimeout is CONNECTIONSTATE_REQUEST_TIMEOUT.
	DefaultHeartbeatTimeout = 10 * time.Second
	// DefaultHeartbeatAttempts is the number of connection state requests
	// sent before the connection is considered lost.
	DefaultHeartbeatAttempts = 3
	// DefaultConfirmTimeout bounds the wait for the L_Data.con of an
	// L_Data.req. The standard leaves it to the client; 3 s covers a busy
	// TP line.
	DefaultConfirmTimeout = 3 * time.Second
	// DefaultQueueSize bounds the inbound telegram queue.
	DefaultQueueSize = 256
	// DefaultSessionKeepAlive is the idle time after which a KNX IP
	// Secure session sends a SESSION_STATUS keep alive. Servers end a
	// session idle for 60 s (SESSION_TIMEOUT); 30 s leaves room for one
	// lost keep alive.
	DefaultSessionKeepAlive = 30 * time.Second
)

// Option configures a [Conn].
type Option func(*options) error

type options struct {
	logger            knx.Logger
	metrics           knx.Metrics
	mon               bool // metrics are configured: build the per-frame arguments
	local             string
	dial              func(ctx context.Context, network, address string) (net.Conn, error)
	nat               bool
	tcp               bool
	secure            *secure.Credentials
	udp               bool
	devmgmt           bool
	layer             knxnetip.TunnelLayer
	address           knx.IndividualAddress
	hasAddress        bool
	requestTimeout    time.Duration
	connectTimeout    time.Duration
	heartbeatInterval time.Duration
	heartbeatTimeout  time.Duration
	heartbeatAttempts int
	confirmTimeout    time.Duration
	waitConfirm       bool
	queueSize         int
	reconnect         bool
	reconnectMin      time.Duration
	reconnectMax      time.Duration
	sessionKeepAlive  time.Duration
	stateFunc         func(knx.State, error)
	// jitter is the random source of the reconnect waits: a uniform
	// value in [0, n]. nil is crypto/rand; tests set it.
	jitter func(n int64) int64
}

func defaultOptions() options {
	return options{
		logger:            knx.NopLogger(),
		metrics:           knx.NopMetrics{},
		layer:             knxnetip.TunnelLinkLayer,
		requestTimeout:    DefaultRequestTimeout,
		connectTimeout:    DefaultConnectTimeout,
		heartbeatInterval: DefaultHeartbeatInterval,
		heartbeatTimeout:  DefaultHeartbeatTimeout,
		heartbeatAttempts: DefaultHeartbeatAttempts,
		confirmTimeout:    DefaultConfirmTimeout,
		waitConfirm:       true,
		queueSize:         DefaultQueueSize,
		reconnectMin:      1 * time.Second,
		reconnectMax:      30 * time.Second,
		sessionKeepAlive:  DefaultSessionKeepAlive,
	}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: tunnel: %s", knx.ErrInvalidOption, fmt.Sprintf(format, a...))
}

// WithLogger sets the logger. Logging is silent by default.
func WithLogger(l knx.Logger) Option {
	return func(o *options) error {
		if l == nil {
			l = knx.NopLogger()
		}
		o.logger = guard.Logger(l)
		return nil
	}
}

// WithMetrics sets the metrics callbacks, which the Conn calls on its
// reporter (knx.Metrics). A method that panics is recovered and logged at
// error level; the connection goes on as if it had returned.
func WithMetrics(m knx.Metrics) Option {
	return func(o *options) error {
		if m == nil {
			m = knx.NopMetrics{}
		}
		o.metrics = m
		return nil
	}
}

// WithLocalAddr binds the client socket to a local address ("10.0.0.5",
// "10.0.0.5:3672", ":0"). By default it binds to every interface on an
// ephemeral port and announces the address the system routes to the
// server from.
func WithLocalAddr(addr string) Option {
	return func(o *options) error { o.local = addr; return nil }
}

// WithDialer sets the function that opens the TCP connection of a
// tunnel (WithTCP, or WithSecure without WithUDP), for an address
// allowlist, a proxy or an in-memory connection. It gets the network
// "tcp4", the server's address and a context that ends with the connect
// timeout or with Dial's context; the tunnel runs over the connection it
// returns and closes it. Its error fails Dial, wrapped. nil keeps the
// default, a net.Dialer. Dial refuses WithDialer for a UDP tunnel, which
// uses an unconnected socket of its own, and with WithLocalAddr (the
// dialer chooses the local address): knx.ErrInvalidOption.
func WithDialer(dial func(ctx context.Context, network, address string) (net.Conn, error)) Option {
	return func(o *options) error { o.dial = dial; return nil }
}

// WithNAT announces the route back endpoint 0.0.0.0:0 in the HPAIs, so
// that the server answers to the source of each datagram: for clients
// behind NAT (Docker port mappings, routers). The server must support it.
func WithNAT(on bool) Option {
	return func(o *options) error { o.nat = on; return nil }
}

// WithTCP connects over TCP (KNXnet/IP core v2, tunnelling v2) instead of
// UDP: no TUNNELLING_ACKs, no NAT concerns, the connection ends when the
// TCP connection does. Not combinable with WithReconnect.
func WithTCP() Option { return func(o *options) error { o.tcp = true; return nil } }

// WithSecure tunnels in a KNX IP Secure session (over TCP, or UDP with
// WithUDP) as
// the user of the credentials: the client authenticates with the user's
// password key and, when the credentials hold the device authentication
// code, verifies the server. See secure.NewCredentials and the keyring
// package for the credentials.
func WithSecure(c secure.Credentials) Option {
	return func(o *options) error {
		if c.UserID == 0 || c.UserID > 127 {
			return invalid("secure user %d (1..127)", c.UserID)
		}
		o.secure = &c
		return nil
	}
}

// WithUDP tunnels over UDP: with WithSecure, the secure session runs over
// UDP (KNXnet/IP Secure unicast sessions) instead of TCP.
func WithUDP() Option { return func(o *options) error { o.udp = true; return nil } }

// WithDeviceManagement opens a device management connection instead of a
// tunnel: Send carries local device management cEMI frames (M_PropRead.req,
// M_PropWrite.req, M_Reset.req) in DEVICE_CONFIGURATION_REQUESTs, and
// Receive returns the server's confirmations. Package devmgmt builds on
// it.
func WithDeviceManagement() Option { return func(o *options) error { o.devmgmt = true; return nil } }

// WithLayer selects the tunnelling layer: link layer (default) or
// busmonitor. Raw tunnelling is not supported.
func WithLayer(l knxnetip.TunnelLayer) Option {
	return func(o *options) error {
		if l != knxnetip.TunnelLinkLayer && l != knxnetip.TunnelBusmonitor {
			return invalid("layer %s: link layer or busmonitor", l)
		}
		o.layer = l
		return nil
	}
}

// WithIndividualAddress requests a specific tunnelling address with the
// extended CRI of tunnelling v2. Servers without tunnelling v2 refuse the
// connection.
func WithIndividualAddress(a knx.IndividualAddress) Option {
	return func(o *options) error { o.address, o.hasAddress = a, true; return nil }
}

// WithRequestTimeout sets the wait for a TUNNELLING_ACK (default 1 s).
// Over TCP it also bounds each write: a frame the server does not take
// within it ends the connection (knx.ErrConnectionLost).
func WithRequestTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalid("request timeout %v", d)
		}
		o.requestTimeout = d
		return nil
	}
}

// WithConnectTimeout sets the wait for a CONNECT_RESPONSE (default 10 s).
func WithConnectTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalid("connect timeout %v", d)
		}
		o.connectTimeout = d
		return nil
	}
}

// WithHeartbeat sets the heartbeat interval, the wait for each
// CONNECTIONSTATE_RESPONSE and the number of attempts before the
// connection is considered lost (defaults 60 s, 10 s, 3).
func WithHeartbeat(interval, timeout time.Duration, attempts int) Option {
	return func(o *options) error {
		if interval <= 0 || timeout <= 0 || attempts < 1 {
			return invalid("heartbeat %v/%v/%d", interval, timeout, attempts)
		}
		o.heartbeatInterval, o.heartbeatTimeout, o.heartbeatAttempts = interval, timeout, attempts
		return nil
	}
}

// WithSessionKeepAlive sets the idle time after which a KNX IP Secure
// session ([WithSecure]) sends a SESSION_STATUS keep alive (default
// [DefaultSessionKeepAlive]). Servers end a session idle for 60 s, so it
// must stay well below that.
func WithSessionKeepAlive(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalid("session keep alive %v", d)
		}
		o.sessionKeepAlive = d
		return nil
	}
}

// WithConfirm sets whether [Conn.Send] of an L_Data.req waits for its
// L_Data.con (default true) and how long (default 3 s).
func WithConfirm(wait bool, timeout time.Duration) Option {
	return func(o *options) error {
		if wait && timeout <= 0 {
			return invalid("confirm timeout %v", timeout)
		}
		o.waitConfirm = wait
		if timeout > 0 {
			o.confirmTimeout = timeout
		}
		return nil
	}
}

// WithQueueSize bounds the inbound telegram queue (default 256). When it
// is full, new telegrams are acknowledged and dropped
// (Metrics.OnDropped "queue_full").
func WithQueueSize(n int) Option {
	return func(o *options) error {
		if n < 1 || n > 1<<16 {
			return invalid("queue size %d", n)
		}
		o.queueSize = n
		return nil
	}
}

// WithReconnect makes a lost connection reconnect with exponential
// backoff between min and max, until the Conn is closed: the backoff
// starts at min and doubles after each failed attempt up to max, and
// each attempt waits a random time between half the backoff and the
// backoff, so that clients which lost the same server do not come back
// together. Telegrams sent while reconnecting fail with
// knx.ErrConnectionLost.
func WithReconnect(min, max time.Duration) Option {
	return func(o *options) error {
		if min <= 0 || max < min {
			return invalid("reconnect backoff %v..%v", min, max)
		}
		o.reconnect, o.reconnectMin, o.reconnectMax = true, min, max
		return nil
	}
}

// WithStateHandler calls f on every state change, with the error that
// caused it (nil for a normal change). f runs on a goroutine of the
// Conn's own, one change after another in order; no goroutine of the
// tunnel (its reader, its supervisor, a Send) waits for it. The changes
// wait in a queue of 16; one that finds it full is dropped and counted
// (Conn.Stats; Conn.State has the current state). Close waits for the
// changes made before it, the final StateClosed included, at most one
// second, then abandons f (counted in Conn.Stats). f may call the Conn's
// methods; Close called on a goroutine the library runs application code
// on (f, or a callback of another Conn, client or server) does not wait
// for f in progress: it abandons it, drops the changes queued, both
// counted, and returns promptly. An f that does not
// return normally (a panic, runtime.Goexit) is stopped there and logged
// at error level with its stack; the Conn goes on as if it had returned.
func WithStateHandler(f func(knx.State, error)) Option {
	return func(o *options) error { o.stateFunc = f; return nil }
}
