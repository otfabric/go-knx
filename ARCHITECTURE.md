# go-knx architecture

## Layers

```
            application
   ┌────────────┴─────────────┐
   │ client (group read/write,│   server (KNXnet/IP server)
   │ respond, subscriptions)  │      │           │
   └──────┬───────────┬───────┘      │        device (group objects, flags)
       tunnel      routing        discovery responder, tunnelling channels,
   (UDP client)  (multicast)      routing, virtual network
          │           │              │
          └─────┬─────┴──────────────┘
           knxnetip (frames)   discovery (search/describe)
                │
              cemi (L_Data, M_Prop...)
                │
              apdu (TPCI/APCI)          dpt (datapoint types)
                │
               knx (addresses, errors, Logger, Metrics, State)
```

- **Codecs** (`knxnetip`, `cemi`, `apdu`, `dpt`) are pure functions over
  byte slices: no I/O, no goroutines, no global state except the DPT
  registry (built at init, read-only). They decode strictly, never panic,
  and the KNXnet/IP encoder refuses to produce a frame its own decoder
  would reject.
- `knxnetip` keeps cEMI frames as octets and `cemi` keeps the TPDU as
  octets, so that each layer can be used and tested alone and unknown
  content passes through unchanged.
- **Transports** (`tunnel`, `routing`) move cEMI frames. Both implement
  `client.Link` (Send, Receive, Close). A `tunnel.Conn` runs over UDP or
  TCP (KNXnet/IP core v2: no TUNNELLING_ACKs, the TCP connection carries
  one client), on the link layer or as a busmonitor, or as a device
  management connection (`WithDeviceManagement`, used by `devmgmt`).
- **Application** (`client`) turns group telegrams into calls and events;
  it does not know whether it runs over a tunnel or routing.
  `client.Device` is remote device management of one device over the same
  link (the `mgmt` services, connectionless or in a transport
  connection); the client's read loop hands it the frames of that device.
  `mgmt.Responder` is the device side, which the server runs for its own
  individual address; its transport layer is driven by `Handle` (frames)
  and `Repeat` (time: answers not acknowledged within 3 s, connections
  idle for 6 s, which it ends with a T_Disconnect). Both sides use the same codecs in `mgmt`
  (`Property`, `Description`); `mgmt.PDT` gives the element size of a
  property datatype, which a tool needs before it reads a table property.
- **Server** (`server`, `device`) is the other side: a KNXnet/IP server
  with a virtual network behind it. A device's group objects can be added
  and removed while the server runs (`Device.Add`, `Device.Remove`), so an
  application changes what a device serves without restarting the server
  and dropping its clients.
- **Security** (`secure`, `datasecure`, `keyring`) is layered in, not
  bolted on: `secure` holds the KNX IP Secure primitives (key
  derivation, CCM, session handshake MACs, SECURE_WRAPPER, the routing
  timer); `tunnel`, `server` and `routing` use them to wrap every frame of
  a secure session or of secure routing in their transports. Data Secure
  works on cEMI frames (`datasecure.Table.Outgoing/Incoming`), so it runs
  over any link; `client.WithDataSecure` applies it. `keyring` reads ETS
  keyrings into credentials, tables and backbone keys.

## Concurrency and resource ownership

| Type | Goroutines | Ends on |
|---|---|---|
| `tunnel.Conn` | reader, heartbeat, supervisor (reconnect) | `Close`, or a lost connection without reconnect |
| `routing.Conn` | reader | `Close` |
| `client.Client` | reader of its link; with Data Secure, one sender of its answers to individually addressed requests | `Close` (closes the link) or link failure |
| `server.Server` | reader per socket, janitor, one sender per tunnelling connection (bounded by the number of tunnelling addresses), one routing sender with routing | `Close` |

Every queue is bounded (inbound telegrams, per-connection sends,
subscriptions, a client's answers with Data Secure); when one is full the
telegram is dropped and `Metrics.OnDropped` is called (a subscription
counts its own drops, the answers are logged). The limits are listed in
[SECURITY.md](SECURITY.md#resource-limits).

Waits end with a deadline, the caller's context or `Close`. `Send` of a
`tunnel.Conn` or `routing.Conn` takes turns: the wait for the turn, for the
acknowledgement, for the confirmation and for the routing flow control
each end with the context of that `Send` or with `Close`. The KNX IP Secure
handshake of `tunnel.Dial` is bounded by the connect timeout and by the
context of `Dial`. The tunnelling client bounds each TCP write by the
request timeout (a write the server does not take ends the connection) and
the writes of `Close` by 1 s. The timer synchronisation of secure routing
is the one wait a context does not shorten: it takes its whole window, and
`routing.Listen` fails when its context ends inside it. A deadline that
ends a call is reported with an error matching `knx.ErrTimeout` and
`context.DeadlineExceeded` (the calls are listed in API.md).

`Close` is safe to call more than once and from several goroutines. The
first call returns after the goroutines have ended and the timers are
stopped (tested with `internal/leak`): the keep alive timer of a secure
tunnel is not started again by its closing frame, and the notify timer of
secure routing is stopped after a notify it was sending. Of concurrent
calls to `server.Server.Close` only the first waits; the others return at
once. A `Start` that fails closes the sockets it opened.

The loops that accept connections and read sockets go on after an error
other than a closed socket, but pause first: 5 ms, twice as long after each
further error up to 1 s, 5 ms again after a success (`internal/backoff`).
`Close` ends a pause.

None of these goroutines (readers, heartbeat and supervisor, send turn,
janitor, timers) runs the application's code or waits for it. The
logger and the metrics of a tunnel, a routing link, a client and a server
run on the type's reporter (`internal/report`), in two lanes, each a
goroutine with a bounded queue, the calls in order, drops counted per
lane: the ordinary lane (1024) takes the log entries and the metrics of
ordinary traffic (`OnFrameSent`, `OnFrameReceived`, `OnRetransmit`); the
security lane (256) takes the metrics of security-relevant facts
(`OnConnect`, `OnDisconnect`, `OnDecodeError`, `OnDropped`), so that a
flood of ordinary traffic or a blocked logger never takes their place
(policy 1.11, OBS-R03). Without metrics there is no security lane. `client.Client.OnTelegram`,
`tunnel.WithStateHandler` and the server's event hook run on a goroutine
of the type's own behind a bounded queue (`guard.Delivery`) that drops,
counts and announces the gap to the next call. `server.Server.Subscribe`,
the `OnChange` handler of a device in a server and the decision points
run on the lane, connection goroutine or decision goroutine that waits
for them, never the UDP read loop or the janitor: the janitor hands the
repetitions of the server's device's answers to the server's own lane.
Each call runs on a goroutine of its own (`guard.RunUntil`), so that
`runtime.Goexit` in a callback ends only that goroutine, and so that
`Close` can stop waiting: it waits for the application's code in
progress or queued before it at most `report.StopWait` (1 s), then
abandons it, counted in `Stats()` until it returns; the library's own
goroutines have ended when `Close` returns. A callback may call `Close`,
which recognises the goroutine it runs on (`guard.OnCallbackGoroutine`:
the entry function of the guard's call goroutine on the caller's stack,
no goroutine identifiers) and does not wait for the calls of that kind in
progress: it abandons them, counted. The stack does not say whose
callback it is, so `Close` of one instance called from a callback of
another abandons the first instance's calls in progress the same way;
telling them apart would need goroutine identifiers or a context
carrying the owner, which the callbacks do not have.
A callback that does not return normally is stopped where the library
called it and logged at error level with its stack; the goroutine goes
on, and a decision that did not return normally refuses.

The server asks `WithConnectAuthorizer` after its own checks of a
CONNECT_REQUEST and before it takes a channel: over UDP on a goroutine of
its own, counted under `s.mu` (at most `maxConnectDecisions` and a
source's share of them, `sourceOf` and `shareOf` in `server/lane.go`, the
next refused at once) and joined by `Close`, which abandons the decision
past `report.StopWait` and then completes the request; over TCP on the connection's goroutine. Its context has the
deadline CONNECT_REQUEST_TIMEOUT, past which its answer is discarded.
`WithTelegramAuthorizer` runs after the sequence and source checks of a
telegram and before `distribute`: over UDP on a lane (`server/lane.go`),
a goroutine per tunnelling connection or routing sender that takes their
telegrams in order, counted under `s.lmu` in a budget per kind with a
share per source (a lane past the share waits, refused only when the
budget is full and its source has its share) and joined by `Close` as
above; over
TCP on the connection's goroutine. Without a decision, tap or device a
telegram over UDP is distributed on the read loop unless its lane runs.
Its context has a deadline of 3 s. The server's logger and metrics are
called by its reporter, its event hook by a delivery of its own with a
queue of its own (`server/report.go`); both are started with the sockets
and drained at the end of `Close`, within its bound. The UDP read loop
calls no code of the application.
Their context is the server's (cancelled by `Close`) or, for a telegram,
the connection's (cancelled when it ends); after a decision allows, the
server checks both again and refuses when either has ended. Every connection has an
identifier that is never reused (`Connection.ID`, `Event.Conn`), and
`WithEvents` reports its facts keyed by it. Every consumer gets its own copy of a telegram: each
subscription, callback and read of a client a copy of the frame and the
value (the last one the decoded telegram itself), each `Subscribe`
callback of a server a copy of the frame it then distributes.

## Tunnelling client state machine

```
disconnected ──Dial──▶ connecting ──CONNECT_RESPONSE E_NO_ERROR──▶ connected
connecting ──refusal / no response in 10 s──▶ closed (Dial returns the error)
connected ──Send: request, wait 1 s for TUNNELLING_ACK, repeat once──▶ connected
connected ──second ACK missing / heartbeat failed 3× / server DISCONNECT_REQUEST──▶ lost
lost ──WithReconnect──▶ reconnecting ──backoff 1 s … 30 s, jittered──▶ connected (new channel, counters reset)
lost ──otherwise──▶ closed (Err() matches knx.ErrConnectionLost)
any ──Close──▶ DISCONNECT_REQUEST (wait ≤ 1 s) ──▶ closed
reconnecting ──Close──▶ wait ≤ 1 s for the CONNECT_RESPONSE in flight, DISCONNECT_REQUEST of its channel ──▶ closed
```

Receiving: a TUNNELLING_REQUEST with the expected sequence number is
acknowledged and delivered; the previous number (a repetition whose ACK
was lost) is acknowledged and dropped; any other is dropped without ACK.
Sending allows one unacknowledged request at a time; an L_Data.req also
waits for its L_Data.con (3 s) unless `WithConfirm(false)`. A feature
request (tunnelling v2) is a request of the same sequence counter: over
UDP it is acknowledged and repeated once like a tunnelling request.

A sequence number is consumed by its acknowledgement and carries one
frame. When the context of a `Send` ends after the request was written and
before its TUNNELLING_ACK, the request stays outstanding: it is not
repeated, and the next `Send` or feature call first waits for that
acknowledgement, for what is left of the request timeout, before it sends
under the next number. Without the acknowledgement the connection is lost,
as for a request that is not acknowledged twice. After a reconnection the
outstanding request is forgotten with the connection it was sent on.

Reconnecting waits a random time between half the backoff and the backoff
before each attempt (the backoff starts at the minimum of `WithReconnect`
and doubles up to its maximum), so that clients which lost the same server
do not all come back at once.

## Server

- One UDP socket on port 3671 (unicast and, when discovery or routing is
  on, the multicast group). Search requests, description requests and
  connection management are answered from it.
- Each tunnelling connection holds one of the configured tunnelling
  addresses; the number of addresses is the connection limit.
- A client's L_Data.req is acknowledged, confirmed to it (L_Data.con) and
  distributed as L_Data.ind to the other clients, the virtual devices and,
  with routing, the multicast group. Devices' responses are distributed the
  same way. Indications received from the multicast group reach clients
  and devices but are never routed back.
- Connections without a heartbeat for 120 s are closed; a client that does
  not acknowledge a request twice is disconnected.
- NAT: a client that sends route back HPAIs gets route back endpoints in
  the CONNECT_RESPONSE, and answers go to the datagrams' sources.
- TCP: the same port accepts KNXnet/IP over TCP; a TCP connection carries
  the frames of one client, its tunnelling or device management
  connections end when it closes, and at most (tunnelling addresses + 4)
  TCP connections are open at a time. A frame whose header is valid but
  whose body does not parse is dropped and the connection kept; a bad
  header closes it. Secure sessions without a frame for 60 s end
  (`WithSecureSessionTimeout`). A secure session or TCP connection must
  authenticate within 10 s (`WithSecureAuthTimeout`); frames before that
  do not extend it, and when all are taken a new one replaces the oldest
  that has not authenticated. A secure tunnel's telegrams carry only its
  own address. A connection request with no free channel is refused
  (E_NO_MORE_CONNECTIONS). The routing timer synchronisation runs under
  the server's WaitGroup, for its whole window whatever becomes of the
  context of `Start`; `Close` ends it. No routing frame is accepted before
  the window has passed.
- Busmonitor connections receive L_Busmon.ind (TP1 frame, status,
  timestamp) of every standard frame. Busmonitor and link layer
  tunnelling exclude each other (E_NO_MORE_CONNECTIONS), as the standard
  asks of an interface, unless `WithConcurrentBusmonitor`.
- Device management connections answer M_PropRead.req for the device
  object (serial number, manufacturer, device descriptor, programming
  mode, interface object list), the router object (medium status) and the
  KNXnet/IP parameter object (addresses, IP configuration, friendly
  name). All properties are read only.

## Decisions

- **Group reads return the first response** (`GroupRead`) or every response
  in a window (`GroupReadAll`). No response is guaranteed; several devices
  may answer; a late answer to an earlier read is indistinguishable from an
  answer to a new one (the protocol carries no correlation).
- **DPT 9 encoding** chooses the smallest exponent and rounds the mantissa
  half away from zero; xknx rounds half to even, which differs only for
  exact ties (documented in `dpt/xknx_test.go`). The largest encodable
  value is 670 433.28: 0x7FFF means "invalid data".
- **Composite DPTs of fixed-width fields** (6.020, 25, 206, 207.600, 219,
  225, 229, 230, 232.601, 235–238, 240, 241, 244–246, 249, 250, 252, 254,
  255) decode to a struct
  per type through one layout codec (`dpt/codecs_layout.go`): a list of
  fields, most significant first, each a flag, an integer, a percentage
  in 255 steps, a scaled period, a DPT 3 step, an enumeration or a
  float32. Reserved bits must be zero to decode; a field value the type
  does not define is refused both ways, so every decoded value encodes
  back to its octets. The text form is `name=value` words and the names
  of the set flags. The layouts follow the KNX master data of schema 23,
  which xknx 4.1.1 agrees with; `TestLayoutsAgainstMasterData` checks that
  each starts its fields and reserves its bits where the master data does.
- **Datapoint table from the KNX master data**: `dpt/masterdata_gen.go` is
  generated by `internal/cmd/gendpt` (`make generate`) from the KNX master
  data (`knx_master.xml` of update.knx.org), which is downloaded into
  `.cache/` and never committed; `dpt/masterdata.lock` pins its URL, schema,
  version and SHA-256, and the generator refuses any other file. The
  registry is the hand-written table (`dpt/table.go`) plus every subtype of
  the master data whose main type has a format the library knows without
  further semantics (booleans, controls, steps, characters, integers,
  floats, strings, enumerations, bit sets; `registerMasterData`); the
  hand-written entries win, and every bit set the master data describes
  takes the names of its bits from it (`Type.Flags`). Tests compare the
  table with the master data (sizes, names, enumeration values, layouts,
  bit names) and fail on a subtype that is
  neither registered nor listed with a reason in `masterDataNotRegistered`.
  A weekly workflow (`masterdata-check.yml`) compares the pin with what is
  published and opens an issue when it differs; updating is
  `make masterdata-update` in a pull request. update.knx.org republishes
  in place, so the pinned file is kept in the Actions cache of main (by
  the lock's hash, refreshed daily by the same workflow), where every pull
  request's `make generate-check` reads it.
- **Standard and extended frames**: an L_Data whose NPDU exceeds 15 octets
  must be an extended frame, on encode and on decode.
- **Routing safety**: hop count 0 is never routed. Outgoing indications
  of `routing.Conn` and of the server are paced by `internal/flowctl`
  (KNX 3/8/5 §2.3.5 flow control): consecutive indications are at least
  1/rate apart (50 per second by default, no bursts). A ROUTING_BUSY
  increments a busy counter N when it arrives more than 10 ms after the
  previous one (the first always counts) and pauses sending until the
  frame's wait time plus a random 0 … N × 50 ms has passed. After the
  pause N stays for N × 100 ms and then drops by one every 5 ms; while
  N > 0 the gap between indications is N + 1 times the normal one (one
  TP1 telegram time, 20 ms, as the unit when the rate is unlimited).
  A ceiling on the pause (`routing.WithMaxBusyPause`,
  `server.WithRoutingMaxBusyPause`, none by default) bounds each pause
  from the busy frame that starts or extends it; N and the reduced rate
  are not changed by it. A ceiling on N (`routing.WithMaxBusyCount`,
  `server.WithRoutingMaxBusyCount`, none by default) bounds the random
  extension, the reduced rate and how long it lasts.
  `routing.Conn.Send` waits for its turn; the server queues indications
  in a bounded queue (`WithQueueSize`) drained by one sender goroutine and
  drops what does not fit (`OnDropped` "routing_rate").
