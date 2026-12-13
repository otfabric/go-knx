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

No reader, timer, supervisor, janitor or sender of the library runs code
of the application or waits for it, and none holds a lock of the library
while the application's code runs. Where each callback runs:

| Callback | Runs on | Queue, when full | Close |
|---|---|---|---|
| `knx.Logger` and the ordinary `knx.Metrics` calls (`OnFrameSent`, `OnFrameReceived`, `OnRetransmit`) of a `tunnel.Conn`, `routing.Conn`, `client.Client` (logger) or `server.Server` | the ordinary lane of the type's reporter: one goroutine, the calls in order | 1024; dropped, counted (`Stats().ReportsDropped`), a warning and `OnDropped` `reports` once it caught up | waits for the calls made before it |
| The security `knx.Metrics` calls (`OnConnect`, `OnDisconnect`, `OnDecodeError`, `OnDropped`) of a `tunnel.Conn`, `routing.Conn` or `server.Server` | the security lane of the type's reporter: one goroutine of its own, the calls in order | 256 of its own: log entries and ordinary metrics never take their place, and a logger or ordinary metric that blocks does not hold them back; dropped, counted (`Stats().SecurityReportsDropped`), `OnDropped` `security_reports` and a warning on the ordinary lane once it caught up | waits for the calls made before it |
| `server.WithEvents` | a goroutine of the server's own, the events in order | 1024 of its own: log entries and metrics never take an event's place; dropped, counted (`Stats().EventsDropped`), and the next event says how many were lost (`Event.LostBefore`) | waits for the events established before it |
| `client.Client.OnTelegram` | a goroutine of the client's own, the telegrams in order | 256 (`client.OnTelegramQueue`), one entry per callback; dropped, counted (`Stats().TelegramsDropped`), and the callback's next telegram says how many it missed (`Telegram.LostBefore`) | waits for the telegrams read before it |
| `tunnel.WithStateHandler` | a goroutine of the Conn's own, the changes in order | 16; dropped, counted (`Stats().StatesDropped`); `Conn.State` has the current state | waits for the changes before it, `StateClosed` included |
| `server.Server.Subscribe`, the `OnChange` handler of a virtual device, `WithTelegramAuthorizer` | over UDP the lane of the connection or routing sender, over TCP the connection's goroutine, the server's own lane for the repetitions of its device's answers, or the caller of `Send`, `GroupWrite`, `Transmit` | the lanes' budgets ([SECURITY.md](SECURITY.md#decision-points)) | waits for the call in progress |
| `WithConnectAuthorizer` | over UDP a goroutine per decision, over TCP the connection's goroutine | 8 decisions, 1 per source | as above |

`Close` waits for what the table says at most one second
(`report.StopWait`) in all. Then it stops waiting: a call still in
progress is abandoned, and what was still queued is dropped without a
call; both are counted in `Stats()` of the type. `Abandoned` is a gauge
of the abandoned calls that have not returned yet; `AbandonedTotal`
counts every abandoned call and never falls. The library's own goroutines
have ended when `Close` returns. A callback may call `Close`: called on
a goroutine the library runs application code on, `Close` does not wait
for the calls in progress of the kinds in the table (the callback that
called it may be among them). It abandons them at once, drops what was
queued for them, counts both in `Stats()`, and returns promptly; the
abandoned calls end on their own, and nothing of that type is called
after `Close` returns. The library recognises such a goroutine by its
stack, without goroutine identifiers, and not by instance: `Close` of
one client, server or Conn called from a callback of another behaves
the same way. A goroutine that is not recognised gets the bounded wait,
never an unbounded one: a callback that calls `Close` from another
goroutine and waits for it, or a logger or metrics method that calls
`Close`, makes `Close` return after the second, with what it abandoned
counted. A decision that `Close` abandons refuses
(`server.ErrDecisionEnded`).
`secure.RoutingTimer.Stop` waits for a send function in progress at most
one second likewise (`RoutingTimer.Abandoned`, a gauge, and
`RoutingTimer.AbandonedTotal`).

Each call runs on a goroutine of its own (`internal/guard`), so that a
callback that panics or calls `runtime.Goexit` ends only that goroutine.
A callback that does not return normally is stopped there and logged at
error level, as `<callback> did not return normally: <value>` followed by
the stack (`client.OnTelegram`, `server.Subscribe`,
`device.Device.Handle`, `tunnel.WithStateHandler`, `server.WithEvents`,
`server.ConnectAuthorizer`, `server.TelegramAuthorizer`); the library
goes on as if it had returned, and a decision that did not return
normally refuses. A panic in a `knx.Metrics` method is recovered and
logged as `knx.Metrics.<method> did not return normally: <value>`. A panic
in a `knx.Logger` method, or in the formatting of a value it logs, is
recovered and the entry dropped, without a log line, since the logger
that failed is the one it would go to. A `runtime.Goexit` in either ends
the reporter's goroutine; the reporter goes on on another, which logs the
exit.

## Metrics

`knx.Metrics` (embed `knx.NopMetrics`) is called on the reporter of the
type (above), after the fact it reports. With no metrics configured (nil or `NopMetrics`), the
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
- **Delivery.** On a goroutine of the server's own (above), with no lock
  held, in the order the server established the facts, after the fact: a
  CONNECT_RESPONSE, an L_Data.con or a DISCONNECT_REQUEST may reach the
  client before the hook sees its event. No goroutine of the server waits
  for the hook. The events have a queue of 1024 of their own, which log
  entries and metrics calls do not share: an event that finds it full is
  dropped and counted (`Server.Stats().EventsDropped`), and the next
  event delivered carries the number lost before it (`Event.LostBefore`),
  so a gap is never silent. Events and the metrics or log entries of the
  same fact run on different goroutines: there is no order between them. The hook gets its own copy; what it changes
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

## Security-event capacity

Ordinary observations never take the capacity of security-relevant
facts, and an application consumer that blocks on the first does not
hold back the second (otfabric/engineering policy 1.11, OBS-R03). The
library keeps them apart with separate queues, each bounded, with a
goroutine and a loss counter of its own:

| Facts | Queue | Lost, counted in |
|---|---|---|
| Log entries; `OnFrameSent`, `OnFrameReceived`, `OnRetransmit` | the reporter's ordinary lane, 1024 | `Stats().ReportsDropped`, `OnDropped` `reports` |
| `OnConnect`, `OnDisconnect`, `OnDecodeError`, `OnDropped` (peers admitted and closed, framing violations, frames refused, limits reached) | the reporter's security lane, 256 | `Stats().SecurityReportsDropped`, `OnDropped` `security_reports` |
| The server's events (`server.WithEvents`) | the event queue, 1024 | `Stats().EventsDropped`, `Event.LostBefore` |

Every queue drops at a full queue rather than wait: no reader, timer or
sender of the library waits for one, whatever the application's code
does. A flood fills its queue only; memory and goroutines stay bounded
by the table above. `Close` waits for each queue at most
`report.StopWait` and counts what it abandons (`Stats().Abandoned`,
`Stats().AbandonedTotal`) and what it drops. The tests are listed in
[TESTING.md](TESTING.md).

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
| `security_reports` | server, tunnel, routing | security metrics calls (`OnConnect`, `OnDisconnect`, `OnDecodeError`, `OnDropped`) dropped because the reporter's security queue was full; `remote` as for `reports` |
| `reports` | server, tunnel, routing | log entries or ordinary metrics calls dropped because the reporter's ordinary queue was full; `remote` is the server's address (server), the server's (tunnel) or the multicast group (routing) |
| `repetitions` | server | a repetition of an unacknowledged answer of the server's device that the server's own lane could not take |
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
