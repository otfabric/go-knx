# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `go-knx`, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Email **security@otfabric.io**, or open a private advisory on GitHub (the [Security](https://github.com/otfabric/go-knx/security) tab → **Advisories** → **Report a vulnerability**), with a description, steps to reproduce (ideally a minimal program or the datagrams), the affected version(s) and the impact you see.

We will acknowledge your report within 48 hours and aim to provide a fix or mitigation within 7 days for critical issues.

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Older releases | No |

## Threat model

KNX controls lighting, blinds, heating, ventilation, access and alarms.
A KNXnet/IP network is part of a building's control system.

| Asset | Threat | What go-knx does | What it cannot do |
|---|---|---|---|
| The building's devices | Unauthorised telegrams (switch off heating, open blinds, trigger scenes) | Sends only what the application asks; never scans, probes or retransmits on its own beyond the protocol's one repetition. A go-knx server asks the application before it admits a connection and before a telegram reaches its virtual network, when the application sets the [decision points](#decision-points) | Prevent telegrams from others: plain KNXnet/IP has no authentication |
| Confidentiality of states | Eavesdropping on group values (presence, alarms) | — | Plain KNXnet/IP is not encrypted |
| The host running go-knx | Malformed or hostile datagrams | Strict decoding (no panics, fuzzed), bounded frame size (1024 octets), bounded queues, bounded connections, deadlines on every wait, rate-limited routing | — |
| A go-knx server | Resource exhaustion by many clients | Connection limit (one per tunnelling address), per-connection bounded queue, heartbeat timeout (120 s), refusal with the standard status codes; on a secure server, sessions and TCP connections that do not authenticate within 10 s end, and a new one replaces the oldest that has not authenticated when all are taken | Rate limiting per source address (not implemented) |
| The KNX IP network | Telegram storms or loops through routing | Routing indications are rate limited (50/s by default); telegrams with hop count 0 are not routed; the server never re-routes indications received from multicast; routing.Conn never forwards | Loops created by other routers |

## KNXnet/IP security limitations

- **KNXnet/IP (tunnelling, routing, discovery) has no security of its own.**
  Any host that can reach UDP port 3671 or the multicast group 224.0.23.12
  can read and send telegrams.
- A tunnelling connection is identified by a channel number and the
  client's control and data endpoints (address and port): the server
  ignores frames of the channel from any other endpoint, including other
  sockets on the client's host. A host on the same network that forges
  the source address and port can still spoof datagrams of a connected
  client.
- NAT mode (route back endpoints) makes the server answer to the source
  address of each datagram, which is spoofable.

## KNX IP Secure and KNX Data Secure

Implemented from public sources (xknx's MIT implementation and the KNX
keyring article; the KNX application notes 158/159 were not available) and
verified for interoperability with xknx 4.1.1, Calimero 3.0-M1 and cB-Sigma
knx v0.2.0 (and its simulator knx-sim's secure-session faults) — **not**
verified for conformance, and not certified
([SPECIFICATIONS](docs/standards/SPECIFICATIONS.md#knx-secure-sources)).

| Feature | Covered | Not covered |
|---|---|---|
| Secure tunnelling (`tunnel.WithSecure`, `server.WithSecure`) | X25519 session over TCP or UDP (`tunnel.WithUDP`), user authentication, device authentication (client verifies when given the code), SECURE_WRAPPER with replay protection, keep alive, close; server binds users to tunnelling addresses, device management for user 1 only, ends sessions that do not authenticate within `server.WithSecureAuthTimeout` (10 s; frames before authentication do not extend a session, and when all sessions or TCP connections are taken a new one replaces the oldest that has not authenticated), drops a tunnel's telegrams whose source is not its own address (negative L_Data.con), ends sessions idle for the session timeout (60 s, `server.WithSecureSessionTimeout`; the client sends a keep alive after 30 s idle, `tunnel.WithSessionKeepAlive`) | secure device management by remote tools beyond property access |
| Secure routing (`routing.WithSecure`, `server.WithSecureRouting`) | backbone key, timer synchronisation as keeper or follower (answers are collected for the whole synchronisation window and the newest is used; no frame is accepted before the window has passed, and a context that ends inside it leaves the timer unsynchronised), latency tolerance, each frame accepted once within it (at most 4096 remembered; more are dropped until older ones expire); plain routing frames dropped | a timer value kept across restarts: a router that hears no time keeper starts its own timer (see below) |
| Data Secure (`datasecure`, `client.WithDataSecure`) | S-A_Data with authentication and confidentiality (or authentication only) for group communication, per sender sequence numbers; S-A_Sync request and response; answering S-A_Sync and group object diagnostics with the device's tool key (the surrogate a tool such as Calimero uses to send secured group telegrams) | asking group peers by S-A_Sync automatically |
| Data Secure tool access (`client.Device`, `client.WithToolKey`, `server.WithToolKey`, `mgmt.Responder`) | remote device management secured with the device's tool key: S-A_Sync, then S-A_Data with tool access, connectionless and in transport connections, as tool and as device; a secured device ignores plain management | device-to-device link keys (P2P key table), secure commissioning with the factory key (FDSK), setting the security mode by function property |
| Keyrings (`keyring`) | signature check, decryption, lookups, writing test keyrings; input bounded (4 MiB, nesting depth 64, 262144 elements) before the signature is checked | — |

Behaviour that matters for security:

- A client configured for security never falls back to a plain
  connection: a failed handshake is an error (`knx.ErrSecurity`).
- A secure server refuses plain connection requests (E_CONNECTION_TYPE);
  search and description stay plain, as the standard requires.
- Frames that fail authentication, replay an old sequence number or carry
  an outdated routing timer are dropped and counted
  (`Metrics.OnDecodeError` / `OnDropped`), never delivered. A secure
  session refuses frames carrying its own serial number; the two ends of
  a session must use different KNX serial numbers.
- The timer synchronisation of secure routing always takes its whole
  window (about 3.3 s at the default latency), and routing frames are
  accepted only after it. `routing.Listen` whose context ends inside the
  window returns the context's error and no `Conn`; a server runs the
  synchronisation until the window has passed or `Close`, whatever becomes
  of the context `Start` was called with.
- A secure router that hears no time keeper during its synchronisation
  window becomes time keeper with its own timer, which counts from 0 when
  the process starts. Until the timer of another router or of an accepted
  frame raises it, it accepts every authentic routing frame whose timer
  value is above its own, whenever that frame was sealed. What a router
  refuses as outdated therefore depends on a synchronisation with a time
  keeper that runs: start a router while the other routers of its backbone
  are up.
- A Data Secure table remembers the last sequence number of each sender
  only while it runs. Persist `Table.Senders()` and
  `Table.ToolSequences()` together with `Table.Sequence()`, and restore
  them (`datasecure.NewTable`, `Table.SetToolSequence`), or a recorded
  telegram is accepted again after a restart.
- A client with Data Secure drops plain telegrams to secured groups.
- The secure session's frames are sealed with AES-128-CCM; the key
  agreement is X25519 (`crypto/ecdh`); comparisons of MACs are constant
  time.
- As a surrogate, a client sends a group telegram for a tool only after
  the tool authenticated with the client's own tool key (S-A_Sync, then a
  tool access S-A_Data). The tool key is the tool's credential: any
  sender that has it may synchronise, and its tool access sequence
  numbers are tracked apart from the group senders'. An S-A_Sync_Req lets its own sequence number be used once only when that number is above the last tool access frame of the sender. The layout of the group object diagnostics request comes
  from observing Calimero, not from the specification.
- A device with a tool key (`server.WithToolKey`) answers no plain
  management request; with a tool key, `client.Device` never falls back
  to plain access, and answers that fail authentication or replay an old
  sequence number are dropped.
- Without a tool key, remote management of a secure server's own
  individual address (property read and write over L_Data) stays plain
  for every tunnelling user: `server.WithSecure` protects the KNXnet/IP
  connections, `server.WithToolKey` the device.
- The tunnelling client bounds every TCP write by the request timeout and
  drops stray datagrams during the KNX IP Secure handshake over UDP. The
  handshake ends with the connect timeout or with the context of `Dial`,
  whichever is first.
- A client with Data Secure sends its answers to individually addressed
  requests (S-A_Sync_Res, the answer to a tool request) from one goroutine,
  through a queue of 16 (`client.WithMaxPendingAnswers`): an answer that
  finds the queue full is dropped and logged at debug level, and each send
  gets 5 s.
- A `Send` of `routing.Conn` or `tunnel.Conn` (and a tunnelling feature
  call) that waits for its turn behind another returns when its context
  ends or the connection closes.
- A Data Secure table starts its sending sequence number at the
  milliseconds since 2018-01-05 when none is given; persist
  `Table.Sequence()` if the clock may go backwards.

## Decision points

An application enforces its own admission and access rules at the
server's boundary, not in every handler, with the decision points below.
Each is unset by default: the server then behaves as the protocol and its
documented defaults say (any host that reaches it may connect and send
telegrams, except where `server.WithSecure` requires a secure session).

| Class of operation | Decision point | Kind | Refusal |
|---|---|---|---|
| A CONNECT_REQUEST: tunnelling (link layer, busmonitor) and device management, over UDP and TCP, plain or in a secure session | `server.WithConnectAuthorizer` (`func(ctx, ConnectRequest) error`) | supplemental | CONNECT_RESPONSE with the status of a `*knxnetip.StatusError` in the error (any but E_NO_ERROR), else E_AUTHORISATION_ERROR |
| A telegram from outside the virtual network: each L_Data.req of a tunnelling client, each routing indication from the multicast group | `server.WithTelegramAuthorizer` (`func(ctx, TelegramRequest) error`) | supplemental | a tunnel's client gets a negative L_Data.con; a routing indication is discarded |
| The authentication of a KNX IP Secure session | `server.WithSecure`: the user table (user ID, password key, bound tunnelling address) | delegated: the table is the credentials; the server checks the session's MAC as KNX IP Secure requires, and binds the user to its address | SESSION_STATUS with `knxnetip.SessionAuthFailed` for an authentication that does not verify, `SessionUnauthenticated` for a frame of a session that has not authenticated; CONNECT_RESPONSE E_CONNECTION_TYPE for a plain connection request |
| A group telegram to a virtual device | the device's group object flags (C, R, W, T, U) | the protocol's own access model | the telegram is not taken; no answer |
| Remote management of the server's own device | `server.WithToolKey` (KNX Data Secure tool access), then the telegram decision of the tunnel that carries it | the protocol's own security | no answer |

Both callbacks are supplemental: the server asks them after the checks
the protocol and its configuration require, and they can only refuse
what those allow. Neither replaces `WithSecure` or `WithToolKey`.

### `server.WithConnectAuthorizer`

- **Where it runs.** With no lock held. Over UDP on a goroutine of its
  own: the read loop goes on serving every other client, search,
  description and routing indication meanwhile. At most 8 decisions over
  UDP run at a time, and 1 per source (see [Sources](#sources)); a
  CONNECT_REQUEST over UDP that comes while 8 are decided, or while one
  of its source is, is refused with E_NO_MORE_CONNECTIONS without asking
  (an `EventConnectRefused`). Only decisions that have not returned
  count: a host with several connections, ETS and a visualisation behind
  one NAT for example, opens them one after another. Over TCP on the
  connection's own goroutine.
- **What it holds.** The request holds nothing of the server but its
  place among the 8 and its source's (over UDP) or, over TCP, its TCP
  slot (tunnelling addresses + 4). No channel or address is taken before the decision.
  The client waits for its CONNECT_RESPONSE.
- **Its context.** Its deadline is CONNECT_REQUEST_TIMEOUT (10 s) after
  the decision is called, when the client no longer waits for the
  answer. Cancelled when the server closes and, over TCP, when the
  server closes the TCP connection (Close, or a newer connection
  replaces it on a secure server). A client that goes away does not
  cancel it.
- **What ends a pending decision.** Its deadline, the server's Close, the
  end of the TCP connection, and the end of the secure session over UDP
  the request came in. A decision that returns after its deadline
  refuses, whatever it decided (`Event.Err` wraps
  `context.DeadlineExceeded`); one that allows after one of the others
  has refused (`server.ErrDecisionEnded`); in both no answer is sent, and
  no connection opens. One that returns an error, panics or calls
  `runtime.Goexit` refuses (`server.ErrDecisionFailed` for the last two).
  A decision that blocks grants nothing and holds what is listed above
  until it returns: the server cannot end the callback.
- **Its input.** `server.ConnectRequest`, a description: the kind of
  connection, the remote address (a network address, not authenticated;
  a UDP source can be forged), TCP or UDP, and for a secure session its
  user (verified by the session's authentication) and identifier; the
  individual address the client asked for in an extended CRI (claimed).
  Changing it changes nothing.
- **What it grants.** The connection, for its life: the server does not
  ask again. The grant ends with the connection (`EventDisconnected`:
  the client's DISCONNECT_REQUEST, heartbeat timeout, two missing
  acknowledgements, the end of its TCP connection or secure session, a
  CONNECT_REQUEST from the same endpoints, Close).
  `server.Server.CloseConnection(id)` ends it from the application. A
  device management connection, once granted, reads every property and
  writes the friendly name without a further decision.
- **Close from the decision.** Close cancels the decision's context and
  waits for it at most one second (`report.StopWait`); a decision that
  has not returned then is abandoned (counted in `Server.Stats`) and the
  request refused. A decision may call Close.

### `server.WithTelegramAuthorizer`

- **Where it runs.** With no lock held, never on the UDP read loop. Over
  UDP on a lane: a goroutine that decides and distributes the telegrams
  of one tunnelling connection, or of one routing sender, in their
  order, while the read loop goes on serving every other client, search,
  description and routing indication. Over TCP on the connection's own
  goroutine, which reads the connection's next frames once it returns.
- **What it holds.** The connection keeps its channel and address; over
  UDP the request has already been acknowledged (TUNNELLING_ACK), and the
  client waits for the L_Data.con (`tunnel.WithConfirm`). Over UDP the
  decision holds its lane: while it runs, 4 more telegrams of that
  connection or sender wait on the lane, and the next one is refused at
  once (a negative L_Data.con and an `EventTelegramRefused`; a routing
  indication is discarded and counted, `OnDropped` "routing_decisions",
  and logged at most once a second). At most 16 tunnelling lanes and 16
  routing lanes run at a time, 2 of each per source. A lane past its
  source's share, or past the 16, waits for its turn on its own 4
  places; it is refused only when the 16 run and its source has its
  share, so that a host with more connections than its share is served
  one after another. Over TCP the client's next frames wait in the
  connection.
- **Its context.** Its deadline is 3 s after the decision is called, the
  wait of a client for its L_Data.con (`tunnel.DefaultConfirmTimeout`).
  Cancelled when the server closes and, for a tunnel, when the
  connection ends (`CloseConnection`, a heartbeat timeout, the end of its
  TCP connection or secure session).
- **What ends a pending decision.** Its deadline, the server's Close and,
  for a tunnel, the end of its connection. A decision that returns after
  its deadline refuses, whatever it decided (`Event.Err` wraps
  `context.DeadlineExceeded`); one that allows after one of the others
  has refused (`server.ErrDecisionEnded`): the telegram is not
  distributed. An error, a panic or `runtime.Goexit` refuses. A decision
  that blocks holds its lane until it returns: the server cannot end the
  callback.
- **Its input.** `server.TelegramRequest`, a description: the origin
  (tunnel or routing), the connection's identifier and channel, the
  remote address (not authenticated), whether it came over KNX IP Secure
  and the session's verified user, and a copy of the frame with its
  destination, service and the values it writes. Its source address is
  claimed by the sender, except on a secure tunnel, where the server has
  checked that it is the tunnel's own (a zero source is replaced by the
  tunnel's address before the decision). Changing the request, its frame
  included, changes nothing.
- **Where it applies.** Before the telegram reaches anything: the other
  tunnelling clients, the virtual devices (whose flags apply after it),
  `Subscribe`, the remote management of the server's own device (a
  property write of the friendly name included), and the multicast group.
  Telegrams of the server itself (`Send`, `GroupWrite`, `Transmit`) and of
  its virtual devices are the application's and are not asked.
- **What it grants.** One telegram.
- **Close from the decision.** As above: from another goroutine; the
  telegram is then refused.

### Sources

The shares above count by source: the IPv4 address, or the IPv6 /64, of
the datagram or TCP connection. A source is a network address, not an
identity. A UDP source can be forged, so a peer that forges many sources
is held only by the budgets (8 connect decisions, 16 lanes of each kind),
not by a share. Behind NAT every client has the NAT's address, so the
share then holds all of them together; a host behind a NAT that needs
more puts a limit per client in front of the server, or uses TCP or KNX
IP Secure.

### The logger, the metrics and the event hook

Between `Start` and the end of `Close` the server calls the logger and
the metrics on its reporter, a goroutine of its own, in the order of the
calls, never on a reader: one that blocks holds the reports after it, not
the clients. The reports wait in a queue of 1024; past that they are
dropped and counted (a warning and `OnDropped` "reports" once the
reporter catches up). The event hook has a goroutine and a queue of 1024
of its own: log entries and metrics calls do not take an event's place. An event that finds its queue full is
dropped and counted (`Server.Stats().EventsDropped`), and the next event
delivered carries the number lost before it (`Event.LostBefore`).

### Facts

Every decision, and every refusal by the server's own checks, is a
`server.Event` (`server.WithEvents`), keyed by the connection's
identifier (`Event.Conn`, never reused, unlike the channel) and the
secure session's: [OBSERVABILITY.md](OBSERVABILITY.md#events).

### Classes without a decision point

Listed in [LIMITATIONS.md](LIMITATIONS.md#decision-points): the
connections a TCP client opens before a CONNECT_REQUEST, search and
description (answers the standard requires to whoever asks), the
requests inside a granted connection (heartbeat, tunnelling features,
device management properties), and on the client side what the
application sends and what a tool asks a client with Data Secure to send
for it.

## Recommendations

- Put KNX IP traffic on its own VLAN or physical network; never expose UDP
  3671 to the internet. Reach installations remotely through a VPN.
- Allow only the hosts that need it to reach KNXnet/IP interfaces (host
  firewall, switch ACLs); block multicast 224.0.23.12 from other segments.
- Prefer discovery and passive monitoring for diagnostics; send telegrams
  only to installations you are responsible for.
- Where devices support it, use KNX IP Secure and Data Secure.
- Run go-knx servers with the fewest tunnelling addresses you need.

## Credential handling

Keys and passwords are never logged and never appear in error messages
(errors name users and addresses only). The key types (`secure.Key`,
`datasecure.Key`, `keyring.Key`) print as `(redacted)` with the verbs of
`fmt`, `%d` included, marshal to `"(redacted)"` with `encoding/json` and
log so with `log/slog`. `secure.Credentials` and the keyring's
`Backbone`, `Interface` and `Device` print their keys and passwords as
`(redacted)` with the verbs of `fmt`, `%d` included, write them so with
`encoding/json` (also inside a `keyring.Keyring`), and log so;
`*datasecure.Table`, `*secure.Session` and `*secure.RoutingTimer` print
a summary without keys. What this does not cover (`%p` of a key, other
encoders) is in [LIMITATIONS.md](LIMITATIONS.md). The library takes derived keys
(`secure.Key`) or passwords and derives them once (PBKDF2-HMAC-SHA256,
65536 iterations); it keeps them in memory for the life of the connection.
knxctl reads secrets from environment variables or the keyring by default
(`KNXCTL_KEYRING_PASSWORD`, `KNXCTL_USER_PASSWORD`, ...); command-line
flags exist for tests and should be avoided on shared hosts.

## Resource limits

What a peer can make go-knx hold or do is bounded. The limits, where they
are enforced and the test of each:

| Limit | Value | Set by | Enforced | Test |
|---|---|---|---|---|
| KNXnet/IP frame | 1024 octets (`knxnetip.MaxFrameLen`) | — | `knxnetip.Parse`, `Marshal`; `ReadFrame` refuses a longer total length after the header, before it reads or allocates the body | knxnetip `TestReadFrameAllocationBudget`, `TestParseAllocationBudget`, `TestReadFrame`, `TestAppendTooLong` |
| Description blocks of a frame | what a frame holds (509 of two octets) | — | `knxnetip.ParseDIBs`: allocation per block of the input, none by a declared length | knxnetip `TestParseDIBsAllocationBudget` |
| Keyring document | 4 MiB, 64 levels, 262144 elements | — | `keyring.Parse`, `Load`, `LoadFile`, before the signature is checked | keyring `TestParseAllocationBudgetAtLimits`, `TestLimits`, `TestMalformed` |
| Inbound queue of a tunnel | 256 frames | `tunnel.WithQueueSize` | newer frames are acknowledged and dropped (`queue_full`) | tunnel `TestQueueFull` |
| Inbound queue of a routing `Conn` | 256 frames | `routing.WithQueueSize` | newer frames are dropped (`queue_full`) | routing `TestReceiveErrorsAndQueue` |
| Routing events | 16 | — | an event that does not fit is dropped | routing `TestLostMessageAndEventOverflow` |
| Own indications remembered to recognise their echo | 1024, for 2 s | — | `routing.Conn` with `WithLoopback` | routing `TestEchoSuppression` |
| Routing indications sent | 50 per second, no bursts | `routing.WithRate`, `server.WithRoutingRate` | `Send` waits its turn; the server queues | routing `TestRateLimit`, server `TestRoutingOutbound` |
| Secure routing frames remembered | 4096 within the latency tolerance | — | `secure.RoutingTimer.Accept` refuses further ones until older ones expire | secure `TestRoutingTimerAcceptBounded` |
| Tunnelling connections of a server | one per tunnelling address, 255 channels | `server.WithTunnelAddresses` | E_NO_MORE_CONNECTIONS | server `TestConnectRefusals`, `TestChannelsExhausted` |
| Device management connections of a server | 4 | — | E_NO_MORE_CONNECTIONS | server `TestDeviceManagementLimit` |
| TCP connections and UDP secure sessions of a server | tunnelling addresses + 4, each | — | a further connection is closed; on a secure server it replaces the oldest that has not authenticated | server `TestTCPLimitPlain`, `TestSecureTCPUnauthenticated`, `TestSecureSessionUDPSpoofedRequests` |
| Time to authenticate a secure session | 10 s | `server.WithSecureAuthTimeout` | the session or TCP connection ends | server `TestSecureSessionUDPUnauthenticatedKeepAlive`, `TestSecureTCPUnauthenticated` |
| Send queue of a server's connection, routing send queue | 128 frames | `server.WithQueueSize` | a frame that does not fit is dropped (`queue_full`, `routing_rate`) | server `TestQueueFull`, `TestRoutingOutbound` |
| Telegrams of a subscription | the buffer given to `Subscribe` | the caller | dropped and counted (`Subscription.Dropped`) | client `TestSubscribe` |
| Responses of `GroupReadAll` | 1000 | `client.WithMaxResponses` | it returns when it has them | client `TestGroupReadAllMaxResponses` |
| Answers of a client with Data Secure waiting for the link | 16 (`client.DefaultMaxPendingAnswers`), sent by one goroutine, 5 s each | `client.WithMaxPendingAnswers`, 1 to 65536 | an answer that does not fit is dropped (debug log) | client `TestAnswersBounded`, `TestAnswersBoundedByOption`, `TestAnswersEndWithClose` |
| Pause of the routing sender after a ROUTING_BUSY | the frame's wait time (up to 65.535 s) plus 0 … N × 50 ms | `routing.WithMaxBusyPause`, `server.WithRoutingMaxBusyPause` (a ceiling; none by default) | `internal/flowctl`, for `routing.Conn` and the server's routing sender | internal/flowctl `TestMaxPause`, routing `TestMaxBusyPause`, server `TestRoutingMaxBusyPause` |
| Busy counter N of the routing sender, which sets the random extension, the reduced rate after the pause (gap × (N + 1)) and its duration (N × 100 ms) | one more per ROUTING_BUSY more than 10 ms after the previous one; no ceiling by default | `routing.WithMaxBusyCount`, `server.WithRoutingMaxBusyCount` | `internal/flowctl`, for `routing.Conn` and the server's routing sender | internal/flowctl `TestMaxCount`, routing `TestMaxBusyCount`, server `TestRoutingMaxBusyCount` |
| Property data of `Device.PropertyWrite` | 250 octets | — | refused before sending | client `TestPropertyWriteTooLong` |
| Servers of `discovery.Search` | 256 | `discovery.WithMaxResults` | it returns when it has them | discovery `TestSearchMaxResults` |
| Pause after an accept or read error of a socket | 5 ms, doubling to 1 s while errors follow each other | — | the server's accept and read loops, `routing.Conn`, the tunnelling client and discovery | server `TestAcceptLoopPausesAfterErrors`, `TestReadLoopPausesAfterErrors`, routing `TestReadLoopPausesAfterErrors`, internal/udp `TestReadPausesAfterDatagramErrors` |
| Wait between reconnection attempts of a tunnel | a random time in the upper half of a backoff from 1 s to 30 s | `tunnel.WithReconnect` | the supervisor of a `tunnel.Conn` | tunnel `TestReconnectWaitsAreJittered`, internal/backoff `TestJitter` |

Two more queues are bounded and drop without a counter: the frames of a
managed device waiting for a `client.Device` (32) and the responses
waiting for a pending group read (16). The rate of datagrams per source
address is not limited.

| Decisions and reports of a server | Value | Set by | Enforced | Test |
|---|---|---|---|---|
| Connect decisions over UDP that run | 8, 1 per source | — | E_NO_MORE_CONNECTIONS without asking | server `TestConnectDecisionBudget`, `TestConnectDecisionShareOfOneSource` |
| Telegram lanes over UDP that run | 16 tunnelling and 16 routing, 2 of each per source; further lanes wait while the 16 run and their source has less than its share, or their source has its share | — | past that a negative L_Data.con, or the indication discarded (`routing_decisions`) | server `TestTelegramDecisionKeepsOthersServed`, `TestRoutingDecisionKeepsOthersServed`, `TestTelegramShareRefusesNoOrdinaryTraffic` |
| Telegrams waiting on a lane | 4 besides the one decided | — | a negative L_Data.con, or the indication discarded | the same |
| Deadline of a connect and a telegram decision | 10 s and 3 s | — | a late decision refuses | server `TestConnectDecisionDeadline`, `TestTelegramDecisionDeadline` |
| Reports to the logger, metrics and event hook | 1024 waiting | — | dropped and counted (`reports`) | server `TestObserversOffTheReadLoop` |

## Known limitations

- Routing write deadlines are 1 s: a blocked multicast send drops the
  telegram rather than stalling the server.
- The server takes the frames of a tunnelling connection over UDP from the
  client's control or data endpoint only, address and port. A host that
  forges both can still send datagrams in the client's name, as said above.
