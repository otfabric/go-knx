# Observability

## Logging

Every networking type takes a `knx.Logger` (`WithLogger`). Logging is
silent by default. Adapters: `knx.NewStdLogger(*log.Logger)`,
`knx.NewSlogLogger(slog.Handler)`. The library's entries are formatted
messages through the printf methods of `knx.Logger`, also with
`NewSlogLogger`: it makes no type assertion for `FieldLogger` or
`ContextLogger`, which that logger implements for the application's own
entries. Logged events: connection state changes (info),
repetitions, drops and ignored frames, replies that cannot be encoded,
read and accept errors of a socket, answers a client with Data Secure
could not queue (debug), lost connections and full queues (warn), and an
application callback that did not return normally (error, see below).
Telegram contents are logged at debug level only.

## Application callbacks

`client.Client.OnTelegram`, `server.Server.Subscribe`, the `OnChange`
handler of a virtual device in a server, `tunnel.WithStateHandler` and the
server's `WithEvents`, `WithConnectAuthorizer` and
`WithTelegramAuthorizer` are called from a goroutine of the library, which
waits for them, with none of its locks held. Each call runs on a
goroutine of its own, so that a callback that panics or calls
`runtime.Goexit` ends only that goroutine. A callback that does not return
normally is stopped there and logged at error level, as
`<callback> did not return normally: <value>` followed by the stack
(`client.OnTelegram`, `server.Subscribe`, `device.Device.Handle`,
`tunnel.WithStateHandler`, `server.WithEvents`,
`server.ConnectAuthorizer`, `server.TelegramAuthorizer`); the reader or
the server goes on as if it had returned, and a decision that did not
return normally refuses. The methods of `knx.Metrics` run on the
library's goroutine itself: a panic in one is recovered and logged as
`knx.Metrics.<method> did not return normally: <value>`, and the library
goes on. `knx.Logger` runs there too: a panic in one of its methods, or
in the formatting of a value it logs, is recovered and the entry dropped,
without a log line, since the logger that failed is the one it would go
to. `runtime.Goexit` in a `knx.Metrics` or `knx.Logger` method ends that
goroutine ([LIMITATIONS.md](LIMITATIONS.md#decision-points)).

A server calls its `knx.Logger`, its `knx.Metrics` and its `WithEvents`
hook on its reporter: one goroutine of the server's own, which makes the
calls one after another in the order the server made them, from `Start`
to the end of `Close` (before and after, the caller makes them). No
reader of the server waits for them: the UDP read loop, which serves
every UDP client, runs no code of the application. The calls wait in a
queue of 1024; when it is full a call is dropped and counted, and once
the reporter has caught up it logs how many at warning level and calls
`OnDropped` with the reason `reports`. `Close` returns after the calls
made before it. A `runtime.Goexit` on the reporter ends that goroutine;
the server starts another, which logs the exit and goes on with the
queue. The `TelegramAuthorizer`, `Subscribe` and the virtual devices run
over UDP on a lane of the connection or routing sender
([SECURITY.md](SECURITY.md#decision-points)).

## Metrics

`knx.Metrics` (embed `knx.NopMetrics`) is called synchronously on the
protocol path, a server's on its reporter (above). With no metrics configured (nil or `NopMetrics`), the
library does not build the address arguments of the per-frame methods, so
an unset `Metrics` adds no allocation to a frame: server
`TestRequestAllocationBudgetUnset` pins the allocations of a tunnelled
telegram with nothing configured. `Metrics` is the only observation found
on a value the application passes; the library makes no type assertion
on it, so a wrapper hides nothing.

| Callback | When |
|---|---|
| `OnConnect(remote, channel)` | a tunnelling connection is established (client) or accepted (server; busmonitor and device management connections too, also when a CONNECT_REQUEST from the same endpoints replaces a connection) |
| `OnDisconnect(remote, channel, err)` | it ends. A client gives a nil `err` on its own close. A server gives a nil `err` for the client's DISCONNECT_REQUEST, `Close` and `CloseConnection` alike; `server.Event.Reason` tells them apart |
| `OnFrameSent(remote, service, size)` / `OnFrameReceived` | every KNXnet/IP frame |
| `OnDecodeError(remote, err)` | a datagram or cEMI frame that did not decode |
| `OnRetransmit(remote, channel)` | a tunnelling request repeated for a missing ACK |
| `OnDropped(remote, reason)` | a frame or telegram that decoded and was not delivered; the reasons are listed below |

## Events

`server.WithEvents(func(server.Event))` reports the server's
security-relevant facts as typed values. The library adds no severity,
schema or exporter.

- **Keys.** `Conn` identifies a connection for the life of the `Server`
  and is never reused (its `Channel` is, and a reconnect from the same
  endpoints keeps the channel with a new `Conn`); it is
  `server.Connection.ID` and the argument of `CloseConnection`. `Session`
  is the KNX IP Secure session's identifier, which a later session may
  take once it has ended. Facts from before a connection exists carry the
  remote address only. Both identifiers have as many values as
  connections or sessions: never use them as metric labels.
- **Identity.** `Remote` is a network address, not authenticated (a UDP
  source can be forged). `User` is verified when `Secure` is set (the
  session's authentication); for `EventAuthenticationFailed` it is the
  user the client claimed.
- **Delivery.** On the server's reporter (above), with no lock held, in
  the order the server established the facts, after the fact: a
  CONNECT_RESPONSE, an L_Data.con or a DISCONNECT_REQUEST may reach the
  client before the hook sees its event. No reader waits for the hook. An
  event that finds the reporter's queue of 1024 full is dropped and
  counted (`reports`). The hook gets its own copy; what it changes
  changes nothing, and a hook that does not return normally is logged
  and changes no outcome.

| Kind | Stage it reports | Keys | Other fields |
|---|---|---|---|
| `EventConnected` | the connection was opened and its CONNECT_RESPONSE handed to the transport (not that the client received it) | `Conn`, `Channel`, `Session` | `ConnectionKind`, `Remote`, `TCP`, `Secure`, `User` |
| `EventConnectRefused` | the CONNECT_REQUEST was refused; `Status` is the status sent, 0 when no answer was sent (the server closed) | `Session` | `Err`: the decision's refusal (`ErrDecisionFailed`, `ErrDecisionEnded` or the application's error), nil when the server refused on its own |
| `EventDisconnected` | the connection was removed: frames on its channel are no longer taken | `Conn`, `Channel`, `Session` | `Reason` (client disconnect, server close, close connection, heartbeat, no acknowledgement, transport closed, replaced), `Err` |
| `EventAuthenticated`, `EventAuthenticationFailed` | a SESSION_AUTHENTICATE was checked and its SESSION_STATUS handed to the transport | `Session` | `User` |
| `EventSessionRefused` | a SESSION_REQUEST over UDP got no answer: every session is authenticated | — | `Remote` |
| `EventSessionEnded` | a secure session ended: with its TCP connection, or over UDP by the client, a timeout or a newer session | `Session` | `Err` |
| `EventTCPRefused` | a TCP connection was closed at accept: every slot taken | — | `Remote` |
| `EventTelegramAllowed` | the `TelegramAuthorizer` allowed; the telegram is distributed next (only with a `TelegramAuthorizer`) | `Conn`, `Channel` (0 for routing) | `Origin`, `Frame` (a copy) |
| `EventTelegramRefused` | the telegram was refused and not distributed; a tunnel's client is sent a negative L_Data.con, a routing indication is discarded | `Conn`, `Channel` | `Origin`, `Frame`, `Err` (`ErrForeignSource` for the source check of a secure tunnel) |

A refusal of the `TelegramAuthorizer` is a fact of the server's virtual
network. It says nothing of a physical bus: go-knx has none.

## Drop reasons

The `reason` of `OnDropped` is one of these constant strings
(`TestDropReasonsDocumented` compares this table with the code):

| Reason | Reported by | When |
|---|---|---|
| `queue_full` | tunnel, routing, server | the inbound queue of a `tunnel.Conn` or `routing.Conn`, or the send queue of a server's connection, is full |
| `duplicate` | tunnel, server | a request repeated with the previous sequence number: acknowledged again, not delivered |
| `sequence` | tunnel, server | a request with a sequence number that is neither the expected nor the previous one |
| `foreign_source` | tunnel | a datagram from another address than the server's |
| `unknown_channel` | server | a tunnelling or device configuration request for a channel that does not exist, or from another endpoint than its client's |
| `routing_rate` | server | the routing send queue is full: the rate or a ROUTING_BUSY holds it |
| `telegram_decisions` | server | a tunnelling client's telegram over UDP that its connection's lane could not take: 4 wait for the one decided, or the 16 lanes run and its source has its share (a negative L_Data.con) |
| `routing_decisions` | server | a routing indication that its sender's lane could not take, as above; discarded, and logged at warning level at most once a second with the count |
| `reports` | server | calls to the logger, metrics or event hook dropped because the reporter's queue was full; `remote` is the server's address |
| `source_address` | server | a secure tunnel's telegram with another source than the tunnel's address |
| `session_replaced` | server | a secure session or TCP connection that had not authenticated, replaced when all were taken |
| `session` | server, routing | a SECURE_WRAPPER of a session the server does not have, or from another address than the session's; in secure routing, a wrapper with a session identifier |
| `session_started` | server | a second SESSION_REQUEST on a TCP connection that has a session |
| `no_session` | server | a SECURE_WRAPPER on a TCP connection without a session |
| `no_security` | server | a SESSION_REQUEST to a server without secure tunnelling, or a routing SECURE_WRAPPER to one without secure routing |
| `unsecured` | server, routing | a plain frame where only secured ones are taken: on a TCP connection of a secure server, or a routing frame with secure routing |
| `authentication` | server, routing | a TIMER_NOTIFY whose MAC does not verify |
| `timer` | server, routing | a routing SECURE_WRAPPER whose timer value is outdated, that was accepted before, or that does not fit the remembered frames |
| `timer_unsynchronised` | server, routing | a routing SECURE_WRAPPER before the timer synchronisation has ended |
| `unexpected` | server | a routing SECURE_WRAPPER that carries another frame than a routing one |

## State

`tunnel.WithStateHandler(func(knx.State, error))` reports connecting,
connected, reconnecting and closed; `Conn.State()`, `Conn.Done()` and
`Conn.Err()` expose the same. `server.Server.Connections()` lists the open
connections with their identifier, kind and last heartbeat;
`Server.Subscribe` taps every telegram on the virtual network (a telegram
a decision refused is not on it).
