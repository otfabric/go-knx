// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/datasecure"
	"github.com/otfabric/go-knx/internal/guard"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/secure"
)

// Defaults.
const (
	// DefaultConnectionAliveTime is CONNECTION_ALIVE_TIME: a tunnelling
	// connection without a CONNECTIONSTATE_REQUEST for this long is
	// closed.
	DefaultConnectionAliveTime = 120 * time.Second
	// DefaultSecureSessionTimeout is SESSION_TIMEOUT: a KNX IP Secure
	// session without a frame for this long is ended.
	DefaultSecureSessionTimeout = 60 * time.Second
	// DefaultSecureAuthTimeout bounds the time from SESSION_REQUEST to a
	// successful SESSION_AUTHENTICATE: a KNX IP Secure session (or a TCP
	// connection of a secure server) that has not authenticated by then
	// is ended.
	DefaultSecureAuthTimeout = 10 * time.Second
	// DefaultQueueSize bounds the telegrams queued for each tunnelling
	// connection.
	DefaultQueueSize = 128
	// DefaultRoutingRate bounds the ROUTING_INDICATIONs the server sends
	// per second. The standard asks routers not to flood the IP network;
	// 50 telegrams per second is the rate of a TP1 line.
	DefaultRoutingRate = 50
)

// Option configures a [Server].
type Option func(*options) error

type options struct {
	listen           string
	iface            string
	name             string
	address          knx.IndividualAddress
	tunnels          []knx.IndividualAddress
	serial           [6]byte
	mac              [6]byte
	discovery        bool
	tcp              bool
	secure           *secureOptions
	secureRouting    *secureRoutingOptions
	concurrentBusmon bool
	routing          bool
	group            string
	aliveTime        time.Duration
	sessionTimeout   time.Duration
	authTimeout      time.Duration
	reqTimeout       time.Duration
	queueSize        int
	routingRate      int
	routingMaxPause  time.Duration
	routingMaxCount  int
	logger           knx.Logger
	metrics          knx.Metrics
	progMode         bool
	ttl              int
	toolKey          *datasecure.Key
	connectAuth      ConnectAuthorizer
	telegramAuth     TelegramAuthorizer
	events           func(Event)
}

func defaultOptions() options {
	return options{
		listen:         fmt.Sprintf(":%d", knxnetip.Port),
		name:           "go-knx server",
		address:        knx.MustParseIndividualAddress("15.15.0"),
		tunnels:        []knx.IndividualAddress{knx.MustParseIndividualAddress("15.15.250")},
		serial:         [6]byte{0x00, 0xFA, 0x00, 0x00, 0x00, 0x01},
		mac:            [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		discovery:      true,
		tcp:            true,
		group:          "224.0.23.12:3671",
		aliveTime:      DefaultConnectionAliveTime,
		sessionTimeout: DefaultSecureSessionTimeout,
		authTimeout:    DefaultSecureAuthTimeout,
		reqTimeout:     time.Second,
		queueSize:      DefaultQueueSize,
		routingRate:    DefaultRoutingRate,
		logger:         knx.NopLogger(),
		metrics:        knx.NopMetrics{},
		ttl:            16,
	}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: server: %s", knx.ErrInvalidOption, fmt.Sprintf(format, a...))
}

// WithListenAddr sets the UDP address to listen on (default ":3671").
func WithListenAddr(addr string) Option {
	return func(o *options) error { o.listen = addr; return nil }
}

// WithInterface selects the network interface whose address the server
// announces and on which it joins the multicast group (discovery,
// routing).
func WithInterface(name string) Option { return func(o *options) error { o.iface = name; return nil } }

// WithName sets the friendly name (at most 30 ISO 8859-1 characters).
func WithName(name string) Option {
	return func(o *options) error {
		if len(name) > 30 {
			return invalid("name of %d characters (at most 30)", len(name))
		}
		o.name = name
		return nil
	}
}

// WithIndividualAddress sets the server's own individual address
// (default 15.15.0).
func WithIndividualAddress(a knx.IndividualAddress) Option {
	return func(o *options) error { o.address = a; return nil }
}

// WithTunnelAddresses sets the individual addresses of the tunnelling
// connections, one per connection: their number is the connection limit
// (default one, 15.15.250).
func WithTunnelAddresses(addrs ...knx.IndividualAddress) Option {
	return func(o *options) error {
		if len(addrs) == 0 || len(addrs) > 255 {
			return invalid("%d tunnelling addresses (1..255)", len(addrs))
		}
		seen := map[knx.IndividualAddress]bool{}
		for _, a := range addrs {
			if seen[a] {
				return invalid("duplicate tunnelling address %s", a)
			}
			seen[a] = true
		}
		o.tunnels = append([]knx.IndividualAddress(nil), addrs...)
		return nil
	}
}

// SecureUser is a user of KNX IP Secure tunnelling.
type SecureUser struct {
	// Key is the user's password key (secure.UserPasswordKey).
	Key secure.Key
	// Address binds the user's tunnel to a tunnelling address of the
	// server; 0 allows any free one.
	Address knx.IndividualAddress
}

type secureOptions struct {
	device secure.Key
	users  map[uint8]SecureUser
}

// WithSecure makes the server a KNX IP Secure interface: tunnelling and
// device management connections need a secure session over TCP (KNXnet/IP
// Secure, SESSION_REQUEST...) authenticated as one of the users (IDs
// 1..127); plain connection requests are refused with E_CONNECTION_TYPE.
// device is the device authentication code (secure.DeviceAuthenticationCode).
// Device management connections are for user 1, the management user.
// Search and description stay plain. WithTCP must stay on.
//
// A session must authenticate within [WithSecureAuthTimeout]; until then
// its frames do not keep it open, and when the sessions (or TCP
// connections) are all taken, a new one replaces the oldest that has not
// authenticated. A tunnel carries only telegrams with its own individual
// address as source (or 0, which the server replaces).
//
// WithSecure alone does not protect the remote management of the
// server's own device (property read and write to its individual address
// through a tunnel): that stays plain for every tunnelling user unless
// [WithToolKey] is set.
func WithSecure(device secure.Key, users map[uint8]SecureUser) Option {
	return func(o *options) error {
		if len(users) == 0 {
			return invalid("secure server without users")
		}
		u := map[uint8]SecureUser{}
		for id, user := range users {
			if id == 0 || id > 127 {
				return invalid("secure user %d (1..127)", id)
			}
			u[id] = user
		}
		o.secure = &secureOptions{device: device, users: u}
		return nil
	}
}

type secureRoutingOptions struct {
	key     secure.Key
	latency time.Duration
}

// WithSecureRouting makes the server's routing (WithRouting) KNX IP
// Secure routing with the backbone key and latency tolerance (0:
// secure.DefaultLatency): routing frames are sent and accepted only in
// SECURE_WRAPPERs, with the synchronised multicast timer.
func WithSecureRouting(key secure.Key, latency time.Duration) Option {
	return func(o *options) error {
		if latency < 0 {
			return invalid("secure routing latency %v", latency)
		}
		o.secureRouting = &secureRoutingOptions{key: key, latency: latency}
		return nil
	}
}

// WithSerial sets the KNX serial number.
func WithSerial(s [6]byte) Option { return func(o *options) error { o.serial = s; return nil } }

// WithMAC sets the MAC address announced in DEVICE_INFO.
func WithMAC(m [6]byte) Option { return func(o *options) error { o.mac = m; return nil } }

// WithDiscovery sets whether the server joins the multicast group and
// answers search requests sent to it (default true). Unicast searches
// and description requests are always answered.
func WithDiscovery(on bool) Option { return func(o *options) error { o.discovery = on; return nil } }

// WithTCP sets whether the server also accepts KNXnet/IP over TCP on the
// same port (default true): core v2 and tunnelling v2 with the
// tunnelling feature services.
func WithTCP(on bool) Option { return func(o *options) error { o.tcp = on; return nil } }

// WithConcurrentBusmonitor lets busmonitor connections coexist with link
// layer tunnelling connections. By default they exclude each other, as on
// a KNX interface: while a busmonitor connection is open, tunnelling
// connections are refused (E_NO_MORE_CONNECTIONS), and the other way
// round. Several busmonitor connections are always allowed. A simulator
// that monitors the telegrams of its own clients needs this option.
func WithConcurrentBusmonitor(on bool) Option {
	return func(o *options) error { o.concurrentBusmon = on; return nil }
}

// WithRouting enables KNXnet/IP routing: telegrams of tunnelling clients
// and devices are sent as ROUTING_INDICATIONs to the multicast group, and
// indications from other routers are delivered to the clients and
// devices.
func WithRouting(on bool) Option { return func(o *options) error { o.routing = on; return nil } }

// WithMulticastGroup sets the routing multicast group (default
// 224.0.23.12:3671; discovery always uses 224.0.23.12).
func WithMulticastGroup(addr string) Option {
	return func(o *options) error { o.group = addr; return nil }
}

// WithMulticastTTL sets the TTL of routing indications (default 16).
func WithMulticastTTL(ttl int) Option {
	return func(o *options) error {
		if ttl < 1 || ttl > 255 {
			return invalid("TTL %d", ttl)
		}
		o.ttl = ttl
		return nil
	}
}

// WithConnectionAliveTime sets the heartbeat timeout of tunnelling
// connections (default 120 s).
func WithConnectionAliveTime(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalid("alive time %v", d)
		}
		o.aliveTime = d
		return nil
	}
}

// WithSecureSessionTimeout sets how long a KNX IP Secure session
// ([WithSecure], [WithSecureRouting] unicast sessions included) may stay
// without a frame before the server ends it (default 60 s).
func WithSecureSessionTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalid("secure session timeout %v", d)
		}
		o.sessionTimeout = d
		return nil
	}
}

// WithSecureAuthTimeout sets how long a KNX IP Secure session of a
// [WithSecure] server, and a TCP connection to it, may stay without an
// authenticated user (default 10 s): from SESSION_REQUEST (over TCP from
// the accept) to a successful SESSION_AUTHENTICATE. Frames received before
// that do not extend it.
func WithSecureAuthTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalid("secure authentication timeout %v", d)
		}
		o.authTimeout = d
		return nil
	}
}

// WithRequestTimeout sets the wait for a client's TUNNELLING_ACK
// (default 1 s).
func WithRequestTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalid("request timeout %v", d)
		}
		o.reqTimeout = d
		return nil
	}
}

// WithQueueSize bounds the telegrams queued for each tunnelling
// connection and, with routing, the routing indications waiting to be
// sent (default 128); when a queue is full, telegrams are dropped.
func WithQueueSize(n int) Option {
	return func(o *options) error {
		if n < 1 || n > 1<<16 {
			return invalid("queue size %d", n)
		}
		o.queueSize = n
		return nil
	}
}

// WithRoutingRate bounds the routing indications sent per second
// (default 50; 0 disables the limit): consecutive indications are at
// least 1/n apart. Indications wait in a queue of WithQueueSize
// telegrams for their turn and for the pause of a ROUTING_BUSY; when the
// queue is full they are dropped and counted (OnDropped "routing_rate").
func WithRoutingRate(n int) Option {
	return func(o *options) error {
		if n < 0 {
			return invalid("routing rate %d", n)
		}
		o.routingRate = n
		return nil
	}
}

// WithRoutingMaxBusyPause bounds the pause of the routing sender after a
// ROUTING_BUSY, the frame's wait time and the random extension together,
// to d, measured from the busy frame that starts or extends the pause. 0,
// the default, leaves the pause to the frame: up to 65.535 s plus the
// extension. The reduced rate after the pause is not changed. A negative
// d is knx.ErrInvalidOption.
func WithRoutingMaxBusyPause(d time.Duration) Option {
	return func(o *options) error {
		if d < 0 {
			return invalid("routing max busy pause %v", d)
		}
		o.routingMaxPause = d
		return nil
	}
}

// WithRoutingMaxBusyCount bounds the busy counter of the routing
// sender's flow control to n. Each ROUTING_BUSY that arrives more than
// 10 ms after the previous one raises the counter by one, and it sets the
// random extension of the pause (up to the counter × 50 ms), how long the
// reduced rate lasts after the pause (the counter × 100 ms) and how
// reduced it is (a gap of the counter + 1 times the normal one). 0, the
// default, leaves the counter unbounded. A negative n is
// knx.ErrInvalidOption.
func WithRoutingMaxBusyCount(n int) Option {
	return func(o *options) error {
		if n < 0 {
			return invalid("routing max busy count %d", n)
		}
		o.routingMaxCount = n
		return nil
	}
}

// WithProgrammingMode sets the programming mode bit of DEVICE_INFO.
func WithProgrammingMode(on bool) Option {
	return func(o *options) error { o.progMode = on; return nil }
}

// WithToolKey secures the remote management of the server's device (its
// individual address) with KNX Data Secure: the server answers only
// S-A_Sync and S-A_Data with tool access under this tool key, and its
// interface object list has a security object (security mode on).
// Without it, remote management is plain.
func WithToolKey(k datasecure.Key) Option {
	return func(o *options) error { o.toolKey = &k; return nil }
}

// WithLogger sets the logger. The server calls it from its reporter, off
// its readers, as WithEvents says.
func WithLogger(l knx.Logger) Option {
	return func(o *options) error {
		if l != nil {
			o.logger = guard.Logger(l)
		}
		return nil
	}
}

// WithMetrics sets the metrics callbacks. The server calls them from its
// reporter, off its readers, as WithEvents says. A method that panics is
// recovered and logged at error level; the server goes on as if it had
// returned.
func WithMetrics(m knx.Metrics) Option {
	return func(o *options) error {
		if m != nil {
			o.metrics = m
		}
		return nil
	}
}
