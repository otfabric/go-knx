# go-knx Releases

Releases are made with the Release workflow (Actions → Release → bump):
it computes the version, tags it and publishes this file's section of
that version as the release notes. Add the section, headed exactly
`## vX.Y.Z` and closed by a line `---`, before running it.

## v0.22.0

**Date:** 2026-12-13
**Previous release:** v0.21.0

## Summary

The metrics calls that report security-relevant facts get a queue of
their own, so a flood of ordinary traffic or a logger or metric that
blocks never takes their place or holds them back. go-knx now follows
otfabric/engineering policy 1.11 (OBS-R03, security-event capacity). No
dependency changes.

## Changes

### Changed

- **The reporter of a `tunnel.Conn`, `routing.Conn` and
  `server.Server` has two lanes.** The log entries and the metrics of
  ordinary traffic (`OnFrameSent`, `OnFrameReceived`, `OnRetransmit`)
  keep the queue of 1024. `OnConnect`, `OnDisconnect`, `OnDecodeError`
  and `OnDropped` now run on a goroutine of their own behind a queue of
  256. Each lane keeps its calls in order; the two are no longer ordered
  with each other. Before, both shared one queue: a blocked logger or a
  flood of frame metrics could drop or delay a connection, a decode error
  or a refusal. Without metrics (`knx.NopMetrics`) there is no second
  goroutine. `client.Client` reports to a logger only and is unchanged.

### Added

- **`Stats().SecurityReportsDropped`** on `server.Server`, `tunnel.Conn`
  and `routing.Conn`: the security metrics calls dropped at a full
  queue or by `Close`. `ReportsDropped` now counts the ordinary lane
  only.
- **Drop reason `security_reports`**: `OnDropped` reports the security
  lane's drops once it caught up, and a warning is logged.

### Documentation

- OBSERVABILITY.md: a section on security-event capacity; the callback
  table and the drop reasons name both lanes. ARCHITECTURE.md and
  TESTING.md follow.
- `.otfabric/policy.yaml` and AGENTS.md: policy 1.11 (was 1.7); the
  docs workflow runs the checker v1.11.2.

### Tests

- `internal/report`: security facts are delivered past a blocked logger
  and past a blocked ordinary metric with the ordinary queue
  overflowing, and only the ordinary counter moves; a flood of security
  facts with the security consumer blocked never waits and adds no
  goroutine, counts its drops for the security lane only and announces
  them; `Close` with both lanes blocked abandons one call per lane.
- `server`: `TestSecurityMetricsApartFromOrdinary`, a tunnel's
  connection reported to `OnConnect` while `OnFrameReceived` blocks and
  the ordinary queue overflows.

---

## v0.21.0

**Date:** 2026-12-09
**Previous release:** v0.20.0

## Summary

`device.Device.Remove` removes group objects from a device, so an
application changes what a running server's device serves (a group
object added, changed or dropped) without restarting the server and
dropping its tunnelling clients. Contributed by Matthew Reed
(otfabric/go-knx#60). The KNX master data pin moves to version 334 with
no subtype changes (otfabric/go-knx#59). No dependency changes.

## Changes

### Added

- **`device.Device.Remove`.** Removes group objects by identity; an
  object the device does not have is ignored. A telegram handled after it
  returns no longer reaches them (no read answered, no write taken); the
  objects keep their values, so one added again goes on with the value it
  had. `Transmit` does not look at the device's objects and still sends
  for an object it is given. Who notices: an application whose group
  objects change while its server runs, which until now could only add.

### Changed

- KNX master data pin: version 334 (was 330; schema 23). No subtype is
  added, removed or changed; only the version and the SHA-256 of
  `dpt/masterdata_gen.go` change (otfabric/go-knx#59).

### Documentation

- docs/standards/SPECIFICATIONS.md and docs/IMPLEMENTATION-STATUS.md
  named master data version 327 after the pin had moved to 330; both now
  name 334.

### Tests

- device `TestDeviceRemove`: the list, `Object`, a removed object
  answering no read and taking no write, re-adding with its value,
  `Remove()` of nothing.
- device `TestConcurrentRemove`: `Remove` and `Add` racing `Handle`,
  `Transmit` and `Objects` under `-race`; no answer once every object is
  removed.
- e2e `TestDeviceRemoveWhileServing`: over UDP, a tunnelling client stays
  connected while the server's device loses an object (reads time out,
  writes are not taken, the other object answers) and gets it back with
  its value.

---

## v0.20.0

**Date:** 2026-12-05
**Previous release:** v0.19.0

## Summary

`Close` called from a callback does not wait for that callback. In
v0.19.0 it waited for itself until the one-second bound
(`report.StopWait`) ran out, then abandoned the callback; now it
recognises the goroutine the library runs the callback on and returns
promptly. `Stats().AbandonedTotal` counts every call `Close` abandoned,
also after it returned. No dependency changes.

## Changes

### Changed

- **`Close` called from a callback returns promptly.**
  `client.Client.Close` from an `OnTelegram` callback, `server.Server.Close`
  from the event hook, a tap (`Subscribe`), a device's `OnChange` handler
  or a decision point, and `tunnel.Conn.Close` from the state handler do
  not wait for the calls of that kind in progress: they are abandoned at
  once and counted (`Stats().Abandoned` until they return), what was
  queued for them is dropped and counted, and `Close` returns. Called
  from any other goroutine, `Close` still waits up to one second.
  Recognised by the stack of the calling goroutine
  (`guard.OnCallbackGoroutine`), not by goroutine identifiers. Not
  recognised: a goroutine the callback starts and waits for, and a
  logger or metrics method that calls `Close`; a miss falls back to the
  bounded wait of v0.19.0 (the second, then abandoned and counted),
  never to an unbounded one. The goroutine is recognised by its stack, not by
  instance: `Close` of one instance called from a callback of another
  abandons the first instance's calls in progress the same way, counted.
  Who notices: a callback that calls `Close` and expected it to take a
  second.

### Added

- `AbandonedTotal` in `server.Stats`, `client.Stats`, `tunnel.Stats` and
  `routing.Stats`, and `secure.RoutingTimer.AbandonedTotal`: how many
  calls of application code `Close` (`Stop`) stopped waiting for, returned
  or not. It never falls; `Abandoned` stays the gauge of those that have
  not returned yet.

### Correction to v0.19.0

- The v0.19.0 notes advise to monitor `Stats().Abandoned` after `Close`.
  `Abandoned` is a gauge: a call that returns soon after `Close` is no
  longer in it. `Stats().AbandonedTotal` (above) counts every abandoned
  call.

### Tests

- Changed: client `TestCloseFromOnTelegram`, server
  `TestCloseFromEventHook`, `TestCloseFromTap`, tunnel
  `TestCloseFromStateHandler` require `Close` to return within half of
  `report.StopWait` (each fails on v0.19.0); the abandonment tests
  require it to take at least `report.StopWait` and at most 3 s.
- New: client `TestCloseFromGoroutineOfOnTelegram`, server
  `TestCloseFromGoroutineOfTap`, tunnel
  `TestCloseFromGoroutineOfStateHandler` (a goroutine started by the
  callback is not recognised: bounded, and the callback counted as
  abandoned), server
  `TestCloseFromAnotherServersTap` (`Close` of one server from a tap of
  another returns promptly, counts the first server's tap in progress as
  abandoned, and nothing of the first server is called after it),
  `TestCloseWaitsForTap` (`Close` from an unrelated goroutine waits the
  second for a blocked tap and abandons it), `internal/guard`
  `TestOnCallbackGoroutine`, `TestCallsRunning`, `TestCallbackNotInlined`
  (fails if the `//go:noinline` directive of the trampoline the
  recognition looks for is removed).
- New: client `TestLinkAbandonedCount` (a link call abandoned in
  progress or started after the abandonment is counted once).
- Changed: the abandonment tests (server `TestCloseWaitsForTap`,
  `TestCloseFromAnotherServersTap`; client `TestCloseAbandonsOnTelegram`,
  `TestCloseAbandonsLink*`; tunnel `TestCloseAbandonsStateHandler`;
  routing `TestCloseAbandonsMetrics`; secure
  `TestRoutingTimerStopAbandonsNotify`; `internal/report`
  `TestReporterStopAbandons`; `internal/guard` `TestCallsRunning`) check
  that `Abandoned` falls to 0 once the call returned and
  `AbandonedTotal` keeps its value.

### Documentation

- `client.Client.Close`, `client.Client.OnTelegram`,
  `server.Server.Close`, `server.Server.Subscribe`, `server.WithEvents`,
  the decision points, `tunnel.WithStateHandler`,
  `device.Device.OnChange`; OBSERVABILITY.md, TESTING.md (C4, C11, L10),
  ARCHITECTURE.md, API.md, docs/api.

## Verification

- `make check`.
- `go test -race -count=3 ./...`.
- gorelease against v0.19.0: compatible changes only (the additions
  above); suggested version v0.20.0.

---

## v0.19.0

**Date:** 2026-12-05
**Previous release:** v0.18.0

## Summary

No goroutine of the library runs the application's code or waits for
it any more: not the readers of `tunnel.Conn`, `routing.Conn` and
`client.Client`, not the tunnel's supervisor and send turn, not the
server's janitor. The logger and the metrics of every type run on a
reporter of the type's own; `OnTelegram`, the tunnel's state handler and
the server's event hook on a goroutine of their own behind a bounded
queue that counts its drops and tells the next call how many it missed.
`Close` waits for the application's code at most one second, then
abandons it and counts it (`Stats()`). `mgmt.Responder` calls its
`Properties` with no lock held.
A minor release of a v0 module: callbacks change goroutine and timing,
and `Close` no longer waits without a bound (Breaking). No dependency
changes; the policy pin stays at 1.7 until the adoption PR.

Policy 1.8 findings ([gap assessment](https://github.com/otfabric/engineering/blob/main/audit/reviews/policy-1.8/go-knx.md)):
closed: KNX-1 (the janitor, the client's reader), KNX-2, KNX-3 (the
tunnel, the routing link, the client), KNX-4, KNX-5, KNX-6. The C1–C12
rows of the callback isolation matrix are in TESTING.md.

## Changes

### Breaking

- **The logger and the metrics of `tunnel.Conn`, `routing.Conn` and
  `client.Client` (logger) run on a reporter**: one goroutine of the
  type's own, the calls in order, a queue of 1024 that drops and counts
  (`Stats().ReportsDropped`, a warning and `OnDropped` "reports", now also
  for the tunnel and the routing link). Before, on the reader, the
  supervisor or the caller. A metric now follows its fact. Who notices: a
  test that reads its metrics right after `Send` returned (go-knx's own
  routing tests now wait for them), and a logger that relied on the
  goroutine that logs.
- **`client.Client.OnTelegram` runs on a goroutine of the client's own**,
  in order, behind a queue of 256 (`client.OnTelegramQueue`) with one
  entry per callback; before, on the reader, which waited for it. A
  telegram that finds the queue full is not given to that callback,
  counted (`Stats().TelegramsDropped`), and the callback's next telegram
  carries `Telegram.LostBefore`. A callback added inside another gets
  the telegrams read after it was added. Reads and `Device` requests
  made from a callback are answered now. Who notices: a callback that
  falls more than 256 telegrams behind, and one that assumed it ran
  before the reader read the next telegram.
- **`tunnel.WithStateHandler` runs on a goroutine of the Conn's own**, in
  order, behind a queue of 16 (`Stats().StatesDropped`); before, on the
  goroutine that changed the state. The handler may call the Conn's
  methods now. Who notices: a handler that read `Conn.State` and expected
  it to equal its argument.
- **The server's event hook has a goroutine and a queue of 1024 of its
  own**; before, the reporter's queue, shared with the logger and the
  metrics. A dropped event is counted in `Server.Stats().EventsDropped`
  and announced by `Event.LostBefore`, not counted as "reports". An event
  and the metrics or log entries of the same fact are no longer ordered
  with respect to each other. Who notices: a monitor that counted dropped
  events through `OnDropped` "reports", and a test that reads its metrics
  as soon as it saw an event (go-knx's own `TestReconnectReported` now
  waits for them).
- **`Close` is bounded.** `server.Server`, `client.Client`, `tunnel.Conn`
  and `routing.Conn` wait for the application's code in progress or
  queued before `Close` at most one second (`report.StopWait`) in all;
  then the calls in progress are abandoned and the queued ones dropped,
  counted in `Stats()` (`Abandoned` until they return). A decision
  `Close` abandons refuses (`server.ErrDecisionEnded`). A callback may
  call `Close` now: it returns after that second. A `client.Link` whose
  `Receive` or `Send` ignores its context is abandoned likewise; the
  subscriptions and `Done` end at `Close` regardless. Before, `Close`
  waited without a bound, and a callback that called `Close` waited for
  itself. Who notices: an application whose callbacks take longer than a
  second at `Close`, and one that relied on `Close` returning only after
  every callback returned.
- **`secure.RoutingTimer.Stop` waits for a send function in progress at
  most `secure.StopWait` (1 s)**, then abandons it
  (`RoutingTimer.Abandoned`); before, without a bound.
- **`mgmt.Responder` may call `Properties` from several goroutines at
  once** when `Handle` is called from several: implementations must be
  safe for concurrent use (before, the responder's lock serialised
  them). An answer whose transport connection ended or moved on while
  it was made is not sent; the request is acknowledged.
- **The server's janitor distributes the repetitions of its device's
  answers on a lane of the server's own**; one that the lane cannot take
  is dropped and counted (`OnDropped` "repetitions", new).
- **No option restores the old behaviour.** Calling the application on a
  protocol goroutine is what let one slow callback hold the others.

Consumers (otfabric organisation; knxctl v0.15.2 and knx-interop v0.10.2
are on v0.18.0):

- **knxctl** uses `tunnel`, `routing`, `client`, `server` and
  `discovery` with its stderr logger, `client.Subscribe` and
  `server.Subscribe`; no `OnTelegram`, state handler, event hook or
  metrics. Its log lines are written by the reporter, still before
  `Close` returns. Bump without code changes.
- **knx-interop own/go-knx** uses `client.OnTelegram` in `monitor` and
  `answer`; both callbacks are quick, guard their state with a mutex or
  a buffered channel, and do not call `Close`. Bump without code changes.

Migration:

- Read metrics and events as facts that arrive after the protocol
  outcome; wait for them in tests.
- Check `Telegram.LostBefore` and `Event.LostBefore`, or
  `Stats().TelegramsDropped` and `Stats().EventsDropped`, where a gap
  matters.
- Make `mgmt.Properties` implementations safe for concurrent use.
- Monitor `Stats().Abandoned` after `Close`: non-zero means a callback
  did not return within a second.

### Added

- `client.Stats`, `Client.Stats`, `client.OnTelegramQueue`,
  `client.Telegram.LostBefore` (also on `client.Response`, which embeds
  `Telegram`; 0 there); `server.Stats`, `Server.Stats`,
  `server.Event.LostBefore`; `tunnel.Stats`, `Conn.Stats`;
  `routing.Stats`, `Conn.Stats`; `secure.StopWait`,
  `RoutingTimer.Abandoned`.

### Fixed

- The readers of `tunnel.Conn` and `routing.Conn` hand their logger and
  metrics calls to a reporter; a method that blocks or calls
  `runtime.Goexit` does not hold or end the reader.
- The server's janitor runs no taps or device handlers; the telegrams it
  repeats are distributed on a lane of the server's own.
- The server's events have a queue of their own, apart from the log
  entries and metrics calls; an event that is dropped is counted and
  announced by the next one (`Event.LostBefore`).
- `mgmt.Responder` calls `Properties` and the `Describer` with no lock
  held; the requests of others and `Repeat` do not wait for them.
- A tunnel's metrics method that blocks no longer holds the send turn:
  the retransmission and every `Send` go on.
- A logger or state handler that blocks no longer holds the tunnel's
  supervisor or `Close`.
- A client's `OnTelegram` callback that blocks no longer holds the
  answers to reads and `Device` requests.

### Tests

- Each fails at v0.18.0 and passes on v0.19.0: server
  `TestJanitorRunsNoApplicationCode`, `TestCloseFromEventHook`,
  `TestCloseFromTap`, `TestCloseAbandonsTelegramAuthorizer`,
  `TestCloseAbandonsConnectAuthorizer`, `TestEventsQueueApartFromLogEntries`,
  `TestTunnelReaderRunsNoMetrics`, `TestTunnelReaderSurvivesGoexit`;
  client `TestOnTelegramOffTheReader`, `TestCloseFromOnTelegram`,
  `TestCloseAbandonsOnTelegram`; tunnel `TestRetransmitOffTheMetrics`,
  `TestCloseAbandonsStateHandler`, `TestCloseFromStateHandler`,
  `TestCloseAbandonsLogger`; routing `TestReaderRunsNoMetrics`,
  `TestReaderSurvivesGoexit`, `TestCloseAbandonsMetrics`; mgmt
  `TestResponderTwoPeers`.
- New: server `TestCloseAbandonsDeviceHandler`,
  `TestRepetitionsOnTheOwnLane`; client `TestCloseAbandonsLinkReceive`,
  `TestCloseAbandonsLinkSend`; mgmt `TestResponderAnswerAfterDisconnect`;
  secure `TestRoutingTimerStopAbandonsNotify`; `internal/guard`
  `TestRunUntil`, `TestRunUntilFinishedAtStop`, `TestDelivery`,
  `TestDeliveryStopAbandons`; `internal/report` tests of the reporter
  (order, drops, abandonment, Goexit, a library panic not contained).
- Changed: routing `TestSend`, `TestSendTurnPassedOn` and server
  `TestReconnectReported` wait for the metrics; client `TestCallbackCallsClient` sends its second telegram
  after the first callback registered the inner one;
  `TestCaptureGroupTelegrams` paces the replay to the callback's queue
  and checks that none was lost.

### Documentation

- `knx.Logger`, `knx.Metrics`, `client.Client.OnTelegram`,
  `client.WithLogger`, `tunnel.WithStateHandler`, `tunnel.WithMetrics`,
  `routing.WithMetrics`, `server.WithEvents`,
  `server.WithConnectAuthorizer`, `server.WithTelegramAuthorizer`,
  `server.WithLogger`, `server.WithMetrics`, `server.Server.Subscribe`,
  `device.Device.OnChange`, `mgmt.Responder`; OBSERVABILITY.md (where
  each callback runs, its queue and `Close`; `reports` for the tunnel
  and routing link; `repetitions`), TESTING.md (C1–C12 matrix, L10,
  L11), LIMITATIONS.md, SECURITY.md, API.md, ARCHITECTURE.md, docs/api.

## Verification

- `make check`.
- `go test -race -count=3 ./...`.
- gorelease against v0.18.0: compatible changes only (the additions
  above); suggested version v0.19.0.
- govulncheck: no vulnerabilities.

---

## v0.18.0

**Date:** 2026-12-04
**Previous release:** v0.17.1

## Summary

The server's UDP read loop, which serves every UDP client, no longer
runs code of the application. Telegram decisions, `Subscribe` and the
virtual devices run over UDP on a goroutine per tunnelling connection or
routing sender, in order, within a budget and a share per source, with a
deadline. The logger, the metrics and the event hook run on a goroutine
of the server's own, in order, behind a bounded queue. The connect
decision over UDP gets a share per source. With these,
[GHSA-w843-v5vc-fv3r](https://github.com/otfabric/go-knx/security/advisories/GHSA-w843-v5vc-fv3r)
is closed in v0.18.0. No API changes; no dependency changes; the policy
pin stays at 1.7. A minor release: the goroutine that calls the
application, and when, changes (Breaking).

Policy 1.8 findings ([gap assessment](https://github.com/otfabric/engineering/blob/main/audit/reviews/policy-1.8/go-knx.md)):

- **Closed for the server's UDP read loop:** KNX-1: decisions, events,
  taps, device handlers, the metrics and the logger no longer run on it.
  Open for the janitor (taps and device handlers of its telegrams run
  there; its logger, metrics and events are on the reporter) and the
  client's reader (`OnTelegram`).
- **Closed for the server:** KNX-3: the server's logger and metrics run
  on its reporter, which the server replaces after a Goexit. The client,
  tunnel, routing link and discovery still call them on their own
  goroutines.
- **Open:** KNX-2, KNX-4, KNX-5, KNX-6.

## Changes

### Breaking

- **The server's `knx.Logger`, `knx.Metrics` and `WithEvents` hook are
  called on the server's reporter**, one goroutine, in the order the
  server made the calls, from `Start` to the end of `Close`; before, on
  the goroutine that established the fact, the UDP read loop included.
  An event or metric now follows the fact: a client may have the
  CONNECT_RESPONSE or L_Data.con before the hook sees its event. When the
  reporter's queue of 1024 is full a call is dropped and counted (a
  warning and `OnDropped` "reports"). `Close` returns after the calls
  made before it. Who notices: an application or test that reads its
  metrics or events right after an answer from the server without
  waiting for them, one that relied on the hook running before the
  answer, and a hook so slow that more than 1024 calls wait.
- **Over UDP, the `TelegramAuthorizer`, `Subscribe` and the virtual
  devices' handlers run on a lane**: a goroutine per tunnelling
  connection or routing sender that takes their telegrams in order; before,
  on the read loop. Without a decision, tap or device nothing changes. A
  lane takes 4 telegrams besides the one it decides; at most 16 lanes of
  each kind run, 2 per source (an IPv4 address or an IPv6 /64), and a
  lane past its source's share or past the 16 waits for its turn. A
  telegram is refused only when its lane is full, or when the 16 run and
  its source has its share: a tunnel's L_Data.req gets a negative
  L_Data.con (an `EventTelegramRefused`; `OnDropped`
  "telegram_decisions"), a routing indication is discarded (`OnDropped`
  "routing_decisions", logged at most once a second). Who notices: a
  client that sends more than 5 telegrams without waiting for their
  L_Data.con while its decision takes time; a tap or device handler that
  assumed the read loop's goroutine; the order of telegrams of different
  connections, which is no longer the order the read loop read them in.
- **A telegram decision has a deadline of 3 s** (a tunnelling client's
  wait for its L_Data.con), over UDP and TCP; one that returns later
  refuses, whatever it decided (`Event.Err` wraps
  `context.DeadlineExceeded`). Before, it had none. Who notices: a
  `TelegramAuthorizer` that takes longer.
- **The connect decision over UDP has a share per source**: one pending
  decision per source among the 8; a further CONNECT_REQUEST from that
  source while its decision is pending is refused with
  E_NO_MORE_CONNECTIONS without asking. Established connections do not
  count. Who notices: a host, or the clients behind one NAT, that sends
  CONNECT_REQUESTs at once while a decision takes time.
- **No option restores the old behaviour.** Calling the application on
  the read loop is what let one slow callback hold every UDP client: an
  option for it would bring that back.

### Fixed

- A `TelegramAuthorizer`, tap or device handler that blocks over UDP
  holds its own connection's or routing sender's telegrams, not the read
  loop: other tunnels' telegrams, heartbeats, connects, searches and
  descriptions are served meanwhile.
- A logger, metrics method or event hook that blocks holds the reports
  after it, not the server's clients.
- A source holds at most its share of the connect decisions over UDP and
  of the telegram lanes; a host with more tunnelling connections than its
  share sends on all of them without a refusal while the budget has room.
- A telegram decision that returns after its deadline grants nothing.

### Tests

- `server`: `TestTelegramDecisionKeepsOthersServed` (C1, C5, order),
  `TestRoutingDecisionKeepsOthersServed` (C1, C5, order, discards),
  `TestTelegramDecisionDeadline` (C7, over UDP and TCP),
  `TestObserversOffTheReadLoop` (C1) and
  `TestConnectDecisionShareOfOneSource` (C5) each fail at v0.17.1.
  `TestReportsDropped` and `TestSourceOf` test the reporter's queue and
  the source of an address. Two guards that pass at v0.17.1 too:
  `TestTelegramShareRefusesNoOrdinaryTraffic` (a host with 4 tunnels
  sending at once through a quick decision gets no refusal) and
  `TestConnectShareRefusesNoConnectionsOneAfterAnother` (a host opens 4
  connections one after another through a decision). A connect
  decision's places are given back when it returns, before the answer.
- `TestConnectDecisionBudget` fills the budget from 8 sources, since one
  source now holds one decision; `TestTelegramAuthorizerBlockingHolds`
  expects the decision's deadline.

### Documentation

- `knx.Logger`, `knx.Metrics`, `server.WithConnectAuthorizer`,
  `server.WithTelegramAuthorizer`, `server.WithEvents`,
  `server.WithLogger`, `server.WithMetrics`, `server.Server.Subscribe`;
  SECURITY.md (decision points, sources: a UDP source can be forged and
  behind NAT it is the NAT's), LIMITATIONS.md, OBSERVABILITY.md (the
  reporter; `telegram_decisions`, `routing_decisions`, `reports`),
  API.md, ARCHITECTURE.md, TESTING.md.

## Verification

- `make check`.
- gorelease against v0.17.1: no API changes.

---

## v0.17.1

**Date:** 2026-12-04
**Previous release:** v0.17.0

## Summary

A patch release for otfabric/engineering policy 1.8 (CONC-R02: bounded
impact of application code). The `knx.Logger` and `knx.Metrics` are now
contained on the server's goroutines: a logger that panics no longer ends
the process, and a logger or metrics method that calls `runtime.Goexit`
no longer ends the server's UDP read loop, accept loop or janitor. The
connect decision is bounded in time and counted. No API changes; no
dependency changes; the policy pin stays at 1.7.

Policy 1.8 findings ([gap assessment](https://github.com/otfabric/engineering/blob/main/audit/reviews/policy-1.8/go-knx.md)):

- **Mitigated:** KNX-1, in part: the connect decision is bounded in time
  and counted.
- **Contained, not closed:** KNX-3 (priority P0): the logger and the
  metrics still run synchronously on the goroutine that calls them, so one
  that blocks still holds it, the server's UDP read loop included, and a
  Goexit outside the server (client reader, tunnel, routing, discovery)
  still ends that goroutine.
- **Open:** KNX-2, KNX-4, KNX-5, KNX-6.

## Changes

### Fixed

- A `knx.Logger` method that panics, on any goroutine of the library, or
  a panic in the formatting of a value it logs, is recovered and the entry
  dropped; before, it ended the process. Every `WithLogger` (client,
  server, tunnel, routing, discovery) wraps the logger it is given; a nil
  or no-op logger is not wrapped.
- A `knx.Logger` or `knx.Metrics` method that calls `runtime.Goexit` on
  the server's UDP read loops, TCP accept loop, janitor, routing sender or
  a connection's sender ends that goroutine only: the server starts it
  again, logs the exit at error level (from a goroutine of its own, so
  that a logger that ends its goroutine again cannot stop the restart)
  and serves on; while it closes, it does not restart it. The TCP
  connection limit is kept across a restart of the accept loop. On a TCP
  connection's goroutine it ends that connection, as before, and its
  session ends with an error that says so.
- Over UDP the `ConnectAuthorizer` runs on a goroutine of its own, at
  most 8 at a time; a further CONNECT_REQUEST over UDP is refused with
  E_NO_MORE_CONNECTIONS (an `EventConnectRefused`). Its context ends
  CONNECT_REQUEST_TIMEOUT (10 s) after it is called, over UDP and TCP; a
  decision that returns later is refused without an answer (`Event.Err`
  wraps `context.DeadlineExceeded`). See SECURITY.md (decision points).

### Tests

- `server`: `TestConnectDecisionKeepsTunnelsServed` (C1),
  `TestConnectDecisionBudget` (C5) and `TestConnectDecisionDeadline` (C7,
  over UDP and TCP).
- `server`: `TestLoggerFailsOnTheReadLoop` (a logger that panics or calls
  `runtime.Goexit` on an undecodable datagram), `TestMetricsGoexitOnTheReadLoop`,
  `TestLoggerFailsOnATCPConnection` (more connections than the TCP limit,
  one after another), `TestLoggerGoexitOnTheJanitor` and
  `TestCloseWhileAWorkerExits` (C10). At v0.17.0 a logger that panics
  (read loop, TCP connection) ends the test process, and the Goexit tests
  on the read loop and the janitor fail.
- `internal/guard`: `TestLogger`; `discovery`:
  `TestDescribeWithAPanickingLogger`; `server`:
  `TestWorkerDoesNotContainALibraryPanic` (a panic of the library itself
  is not contained).

### Documentation

- `knx.Logger`, `knx.Metrics`, `server.WithConnectAuthorizer`,
  `server.WithEvents`; SECURITY.md (decision points), API.md,
  OBSERVABILITY.md, ARCHITECTURE.md, LIMITATIONS.md, TESTING.md.

## Verification

- `make check`.
- gorelease against v0.17.0: no API changes; v0.17.1 is a valid version.

---

## v0.17.0

**Date:** 2026-11-29
**Previous release:** v0.16.0

## Summary

The server gets decision points and typed security events, and an application callback can no longer stop the library by ending its goroutine. `server.WithConnectAuthorizer` decides each CONNECT_REQUEST and `server.WithTelegramAuthorizer` each telegram that a client or the routing multicast hands the server, before it has any effect; both are supplemental to the checks the server already makes, and a decision that fails, panics, ends its goroutine or allows after its connection or the server ended refuses. `server.WithEvents` reports connects, refusals, disconnects with their reason, authentication results and the end of secure sessions, keyed by a connection ID that is never reused. A callback that called `runtime.Goexit` (a `Subscribe` or `OnTelegram` callback calling `t.FailNow`, for example) ended the server's UDP read loop or the client's reader; callbacks now run on a goroutine of their own and the library goes on, and a `knx.Metrics` that panics is recovered and logged. The engineering policy pin moves to 1.7 (SEC-R02, OBS-R02).

## Changes

### Added

- `server.WithConnectAuthorizer(ConnectAuthorizer)`: decides a tunnelling, busmonitor or device management CONNECT_REQUEST after the server's own checks and before it assigns a channel. The `ConnectRequest` carries the kind, the remote address and port, TCP or UDP, and for a secure session the authenticated user and the session ID; the individual address the client asked for, if any. A refusal answers with E_AUTHORISATION_ERROR, or the status of a `*knxnetip.StatusError` the decision returns.
- `server.WithTelegramAuthorizer(TelegramAuthorizer)`: decides each L_Data.req of a tunnel and each routing indication before the server distributes it, acts on it as a device or confirms it. The `TelegramRequest` carries the origin, the connection ID and channel, the remote address, the secure user and a copy of the frame. A refused tunnel telegram gets a negative L_Data.con; a refused routing indication is discarded.
- `server.WithEvents(func(Event))`: `EventConnected`, `EventConnectRefused`, `EventDisconnected` (with a `Reason`), `EventAuthenticated`, `EventAuthenticationFailed`, `EventSessionRefused`, `EventSessionEnded`, `EventTCPRefused`, `EventTelegramAllowed` and `EventTelegramRefused`, each with the connection ID, channel, kind, session, remote address and the error or status of a refusal. Events are reported synchronously, with no lock held, in the order the goroutine that established them did.
- `server.Server.CloseConnection(id)`: ends one connection, as the server ends it at a heartbeat timeout; it returns an error matching `knx.ErrClosed` when no such connection is open.
- `server.Connection.ID` (unique for the server's life, never reused) and `server.Connection.Kind`; the types `ConnectionKind`, `ConnectRequest`, `TelegramRequest`, `Event`, `EventKind`, `Reason`, and the sentinels `ErrDecisionEnded` (matches `knx.ErrClosed`), `ErrDecisionFailed` and `ErrForeignSource`, which an event's `Err` carries.

### Changed

- Application callbacks (`server.Server.Subscribe`, a device's `OnChange` as the server runs it, `client.Client.OnTelegram`, `tunnel.WithStateHandler`, `server.WithEvents`) run on a goroutine of their own, which the calling goroutine waits for: a panic or `runtime.Goexit` in one is logged and the library goes on as if it had returned. `tunnel.WithStateHandler` was called directly and is now guarded as well.
- A `knx.Metrics` method that panics is recovered and logged instead of ending the process. The arguments of the per-frame metrics (`OnFrameReceived`, `OnFrameSent`) are built only when metrics are configured: a tunnelled telegram with nothing configured allocates 8 times instead of 9.
- A CONNECT_REQUEST from the endpoints of an open connection, which the server answers by replacing it, now reports the old connection's `OnDisconnect` (with an error) and the new connection's `OnConnect`; before, neither was called.
- An eviction of the oldest secure session over UDP is counted and logged after the server's lock is released.
- The engineering policy pin is 1.7 (`.otfabric/policy.yaml`, docs workflow v1.7.0).
- KNX master data pin: version 330 (was 327; schema 23); no subtype is added, removed or changed (#52).

### Fixed

- A `Subscribe` or device callback that called `runtime.Goexit` ended the server's UDP read loop: the server stopped answering every UDP client while its connections stayed open. A client's `OnTelegram` callback that did so ended the client's reader, and `Done` closed with a nil `Err`. Both now go on.
- `knx.Metrics` documentation: `OnDisconnect` with a nil error also reports a client's DISCONNECT_REQUEST, not only an application's close; `OnDropped` counts outbound frames too. `knx.FieldLogger`, `knx.ContextLogger` and `knx.NewSlogLogger` no longer claim the library logs through the structured methods: it uses the printf methods only.
- `TestChannelsExhausted` could report the last connection's sender as a leaked goroutine; the Extended fuzz job runs on Go 1.27 (#51).

### Documentation

- SECURITY.md "Decision points": the classes of operation, each decision point's goroutine, holdings, context, ending events, input, grant and behaviour at `Close`, the identity each field gives, and the classes without a decision point. LIMITATIONS.md "Decision points" lists what is not decided (the TCP accept, search and description, requests within a granted connection, `mgmt.Responder`, the client side) and what is not reported. OBSERVABILITY.md "Events" and a rewritten "Application callbacks"; ERRORS.md "Refusals of the server's decision points"; API.md, ARCHITECTURE.md, TESTING.md and docs/IMPLEMENTATION-STATUS.md (the refusal statuses as deviations); docs/api regenerated.

### Tests

- server `decision_test.go`: refusal of connects of each kind and over TCP and UDP, the decision's input, a decision that errs, panics or calls `runtime.Goexit` refuses, a late allow after `Close` or after the connection ended refuses, a refuse-all sweep over eight kinds of telegram (group write, read and response, property write and read, device descriptor read, T_Connect, broadcast) with none reaching the bus or another client, a blocking decision holds only its own connection, routing indications, the secure-session events, `CloseConnection`, a reconnection reported, and callbacks that end their goroutine. `ExampleWithTelegramAuthorizer`.
- server `TestRequestAllocationBudgetUnset`: at most 8 allocations per tunnelled telegram with nothing configured (`testing.AllocsPerRun`, go1.27.4 darwin/arm64); `TestRequestAllocationsConfigured` checks that the measurement sees a decision point.
- server `TestConnectAuthorizerSecureSession`, `TestTelegramAuthorizerSecureRouting`, `TestSessionEndedCauseTCP`, `TestDeviceManagementAndFeatureRequests`; internal `TestEndSessionOnce`, `TestDisconnectOnce`, `TestAcceptAfterClose`, `TestTCPWriteErrorIsCause` (a session or connection that ends twice is reported once; a connection accepted during `Close` is closed; a failed TCP write is the cause of the end).
- internal/guard `TestRunGoexit`, `TestMetrics`; client `TestOnTelegramGoexit`; tunnel `TestStateHandlerFailures`.

---

## v0.16.0

**Date:** 2026-11-19
**Previous release:** v0.15.0

## Summary

The bits of a bit set are named, and the KNX master data pin moves to version 327. Matthew Reed's `dpt.Type.Flags` (otfabric/go-knx#48) names each bit of the DPT 21, 22, 26 and 30 subtypes as the KNX master data names them, least significant bit first. It covers the hand-written subtypes as well as those registered from the master data, so an application can show or set a bit set's flags by name instead of by bit number. update.knx.org republished the schema-23 master data in place as version 327, which adds 253.600; the pin follows it, and the pinned file is now cached where every pull request can read it (otfabric/go-knx#49).

## Changes

### Added

- `dpt.Type.Flags`: the names of a bit set's bits (DPT 21, 22, 26, 30). `Flags[i]` names bit i of the decoded value; it is `""` for a reserved bit or a field wider than one bit (the scene number of 26.001). A bit the master data names only by its values takes the text of its set value (26.001 bit 6, "scene is inactive"). Nil for the other kinds and for the bit sets without a subtype in the master data (21.1200, 21.1201). The names are the master data's own, spelling included. Contributed by Matthew Reed (otfabric/go-knx#48).

### Changed

- `dpt/masterdata.lock` pins KNX master data version 327 (was 326; schema 23). It adds 253.600 `DPT_Relative_Control_xyY`, which is listed in `masterDataNotRegistered` (no codec for its layout). No subtype is removed or changed, and the registry still has 334 subtypes.

### Fixed

- CI: `make generate-check` failed on every pull request once update.knx.org replaced the pinned file, because the only cached copy was saved in pull request scopes, which other pull requests cannot read. `masterdata-check.yml` now saves the pinned file in main's cache, when the lock changes and daily (otfabric/go-knx#49).

### Documentation

- ARCHITECTURE.md, TESTING.md, docs/IMPLEMENTATION-STATUS.md and docs/standards/SPECIFICATIONS.md describe `Type.Flags`, master data version 327 and the cache on main; docs/api/dpt.md regenerated.

### Tests

- dpt `TestBitSetFlags`: every registered bit set with a master data subtype has one name (or none) per bit, and the others and the other kinds have none. It also checks named and reserved bits of 21.100, 21.101, 22.1000, 26.001 and 30.1010.
- dpt `TestMDFlags`: no named bit, reserved and wide fields, the default set text, the order of the fields, a bit named by its set value, fields beyond the size.
- dpt `TestBitSetFlagsRoundTrip`: every named bit, set alone, encodes and decodes to that bit.

---

## v0.15.0

**Date:** 2026-11-18
**Previous release:** v0.14.0

## Summary

95 more datapoint subtypes, and a datapoint table generated from the KNX master data. Matthew Reed's proposal (otfabric/go-knx#45) adds 93 subtypes: the DPT 20 enumerations of HVAC, lighting, DALI, sunblinds, metering, RF and EV charging, the 2-bit enumerations of DPT 23, and the composite types of the 200 range (mode with delay, alarm information, metering value, M-Bus address, HSV colour, tariff energy, prioritised mode control, DALI diagnostics, converter status and test result, blind positions and sunblind actuator status, lighting actuator status, battery information, colour temperature transition and control, relative RGB and RGBW control, geographical location). The KNX master data (`knx_master.xml` of update.knx.org, schema 23, version 326) is now pinned in `dpt/masterdata.lock` and generated into `dpt/masterdata_gen.go`, never stored; the registry is checked against it and takes from it the subtypes of the known formats that the hand-written table lacks (14.081, 20.613). A weekly workflow reports new master data. 334 subtypes are registered. Also fixed: `discovery.Search` and `discovery.Describe` stop waiting when their context ends (otfabric/go-knx#44).

## Changes

### Added

- Datapoint types 6.020, 9.031, 13.1200, 13.1201, 14.081, 14.1200, 14.1201, 20.001, 20.004–20.008, 20.011–20.014, 20.017, 20.020–20.022, 20.100, 20.101, 20.104, 20.106, 20.108–20.116, 20.120–20.122, 20.600–20.613, 20.801–20.804, 20.1000–20.1003, 20.1219–20.1221, 21.107, 22.102, 23.001–23.003, 23.102, 25.1000, 30.1010, 206.100, 206.102, 206.104, 206.105, 207.600, 219.001, 225.001, 225.002, 229.001, 230.1000, 232.601, 235.001, 236.001, 237.600, 238.600, 240.800, 241.800, 244.600, 245.600, 246.600, 249.600, 250.600, 252.600, 254.600 and 255.001, and the main types 23, 25, 30, 206, 207, 219, 225, 229, 230, 235–238, 240, 241, 244–246, 249, 250, 252, 254 and 255.
- The values `StatusMode`, `DoubleNibble`, `ModeNext`, `AlarmInfo`, `ScalingSpeed`, `MeteringValue`, `MBusAddress`, `HSV`, `TariffEnergy`, `PriorityControl`, `DALIGearDiagnostic`, `DALIDiagnostic`, `CombinedPosition`, `ConverterStatus`, `ConverterTestResult`, `ColourTransition`, `ColourTemperatureControl`, `GeoLocation`, `LightingActuatorStatus`, `BlindsStatus`, `BatteryInfo`, `RelativeRGBW` and `RelativeRGB`, each with its `Kind`. As text they are `name=value` words and the names of the set flags (`height=50.2 slats=0.0 height-valid`), which `Format` writes and `Parse` reads.
- `dpt/masterdata_gen.go`, generated by `internal/cmd/gendpt` from the KNX master data pinned (URL, schema, version, SHA-256) in `dpt/masterdata.lock`. The XML is downloaded into `.cache/` and never committed. Make targets: `generate` (download the pinned file, refuse any other, regenerate), `masterdata-update` (pin the newest published file, probing the ETS project schemas above the pinned one, and regenerate), `masterdata-check` (report subtypes added, removed or changed upstream; exit 1), `masterdata-fetch`.
- Subtypes of the master data whose main type has a format the library knows without further semantics (DPT 1–5, 6–9, 12–14, 16, 20–23, 29, 30) and that the hand-written table does not list are registered from the generated table, with the master data's name, text, unit and range; values the master data marks reserved are not values of an enumeration.
- `.github/workflows/masterdata-check.yml`: every Monday, compares the pin with update.knx.org and opens, updates or closes the issue "KNX master data: upstream changes available" with the subtypes that changed and the diff of the generated file.

### Changed

- An enumeration narrower than 8 bits (the main type 23) refuses to encode a value that does not fit its width.
- 207.600, 241.800, 246.600, 252.600 and 254.600 follow the field order of the KNX master data of schema 23, which xknx 4.1.1 also uses (#45 followed schema 20, which lists their fields in the reverse order; no release had that order): 207.600 is the actual value, then the flags from failure (bit 7) to actual value valid (bit 0); 241.800 height, slats, then slats valid (bit 15), height valid, 3 reserved bits, failure (bit 10) to upper end (bit 0); 246.600 fully charged (bit 10), duration failure, battery failure, then the charge level; 252.600 the steps of red, green, blue and white, then the validity of red (bit 3) to white (bit 0); 254.600 the steps of red, green and blue. Their text lists the fields in this order.
- The release workflow no longer builds and tests otfabric/knxctl against the candidate before tagging: a downstream module does not block a release, and dependants are bumped after it is cut.

### Fixed

- `discovery.Search` and `discovery.Describe` could set the read deadline of a wait after their context had ended, replacing the deadline that the context's end had set: the call then returned the context's error only when that wait ended, up to the whole timeout of `Search` and a third of the timeout of `Describe`. With a context that had already ended, they sent their request and often returned only then. Both calls now check the context after each read deadline they set and before they send: they stop waiting when the context ends and return the documented error, matching `knx.ErrTimeout` and `context.DeadlineExceeded` at a deadline and `context.Canceled` on a cancellation, and an ended context sends nothing. The doc comments of both calls say so; docs/api regenerated.

### Documentation

- docs/standards/SPECIFICATIONS.md names the KNX master data, its schemas and the pinned version as a source; docs/standards/LICENSING.md says the XML is not stored and the generated facts are. ARCHITECTURE.md, TESTING.md, CONTRIBUTING.md and docs/IMPLEMENTATION-STATUS.md describe the generated table, the make targets and the weekly check; IMPLEMENTATION-STATUS.md lists the master data subtypes not registered, with the reason in `masterDataNotRegistered`.

### Tests

- Hand-made vectors, boundary and invalid values, and text round trips for every added type; the registry-wide round-trip, exhaustive small-type and fuzz tests cover them.
- dpt `TestMasterDataLock`, `TestMasterDataCoverage` (every master data subtype registered or listed with a reason), `TestRegistryAgainstMasterData` (sizes, names, enumeration values), `TestLayoutsAgainstMasterData` (field boundaries and reserved bits of every layout), `TestMasterType`, `TestMasterRegisteredRoundTrip`; `internal/cmd/gendpt` tested on its own sample file (98 %).
- discovery `TestEndedContextReturnsPromptly`: `Search` and `Describe` with a timeout of 10 s return within 1 s of their context's end, whether the deadline had passed or the context was cancelled before the call (and then no request reaches the server) or it ends while they wait, ten runs of each. `TestDeadlineIsTimeout` gives every row that timeout.
- client `TestAnswersBounded` and `TestAnswersBoundedByOption` record the goroutines by ID (`internal/leak`) instead of counting all goroutines of the process, so a failure names each goroutine left behind.
- `TestSecretsRedactedEveryVerb` compares `%p` with the value's address instead of searching it for the key octets, which an address can contain (it failed on macOS).

---

## v0.14.0

**Date:** 2026-11-16
**Previous release:** v0.13.0

## Summary

Deadlines and redaction, the remaining calls. A deadline in `tunnel.Conn.Receive`, `routing.Conn.Receive`, `discovery.Search` and `discovery.Describe` gives an error matching `knx.ErrTimeout` and `context.DeadlineExceeded`, as in the other calls of `tunnel`, `routing`, `client` and `devmgmt`. A `*secure.RoutingTimer` prints a summary without its key.

## Changes

### Breaking

- An expired deadline of `tunnel.Conn.Receive`, `routing.Conn.Receive`, `discovery.Search` and `discovery.Describe` gives an error matching `knx.ErrTimeout` and `context.DeadlineExceeded` (it was the context's error itself, `context.DeadlineExceeded`, which did not match `knx.ErrTimeout`). The message is `knx: timeout: tunnel: context deadline exceeded`, with `routing` and `discovery` likewise. A cancelled context still gives `context.Canceled` only, and `tunnel.Conn.Receive` still returns a frame already queued whatever the state of the context. The errors of `devmgmt.Conn.PropRead` and `PropWrite` at a deadline, which read the tunnel with `Receive`, are unchanged, their message too. Who notices: code that compares the error with `==` (`err == context.DeadlineExceeded`), that tells a deadline from a timeout of the library by `knx.ErrTimeout` (a `Describe` that got no answer within its own timeout matches `knx.ErrTimeout` alone), or that reads the message. Restore path: `errors.Is(err, context.DeadlineExceeded)` tells the deadline, tested before `knx.ErrTimeout`; `errors.Is(err, context.Canceled)` a cancellation.

### Added

- `String` and `Format` on `*secure.RoutingTimer`.

### Changed

- `*secure.RoutingTimer` prints a summary with the verbs of `fmt` that call a method of the value, `%#v` and `%d` too: `secure.RoutingTimer{Serial: 00FA:01020304, Latency: 1s, Key: (redacted)}`; nil prints `<nil>`. It printed its unexported fields: the backbone key, the start time, a function address and the lock. `log/slog`'s text handler writes the summary; `encoding/json` writes `{}`, and `%p` and `%T` print, as before. `Authenticated` and `TimeKeeper` report its state.

### Documentation

- API.md and ERRORS.md: `tunnel.Conn.Receive`, `routing.Conn.Receive`, `discovery.Search` and `Describe` among the calls that match `knx.ErrTimeout` and `context.DeadlineExceeded` at a deadline. API.md and SECURITY.md: the summary of `*secure.RoutingTimer`. LIMITATIONS.md: the entry on expired deadlines removed; the routing timer no longer among what the redaction does not cover. TESTING.md: the discovery deadline rows that wait real time. Doc comments of the four calls. docs/api regenerated.

### Tests

- The deadline of `tunnel.Conn.Receive`, `routing.Conn.Receive`, `discovery.Search` and `Describe`: passed before the call, passing while it waits, cancelled before and while it waits; for the tunnel, frames already queued returned with an ended context. `devmgmt.Conn.PropRead` and `PropWrite` whose deadline passes while they wait for the confirmation, with the message, and cancelled. Every verb of `fmt`, `encoding/json` and `log/slog` of a `*secure.RoutingTimer`, and a nil one.

---

## v0.13.0

**Date:** 2026-11-16
**Previous release:** v0.12.0

## Summary

Deadlines, redaction and flow control. A deadline in `tunnel.Dial`, `tunnel.Conn.FeatureGet` and `FeatureSet`, `routing.Listen` and `routing.Conn.Send` gives an error matching `knx.ErrTimeout` and `context.DeadlineExceeded`, as in the other calls since v0.12.0. The key types print `(redacted)` with the verbs of `fmt`, `%d` included, and marshal to `"(redacted)"` in JSON; so do the keys and passwords of `secure.Credentials` and the keyring entries; a Data Secure table and a secure session print a summary without keys. `devmgmt` discards the confirmations queued before each request. New: a ceiling on the busy counter of the routing flow control, none by default.

## Changes

### Breaking

- An expired deadline of `tunnel.Dial`, `tunnel.Conn.FeatureGet`, `FeatureSet`, `routing.Listen` and `routing.Conn.Send` gives an error matching `knx.ErrTimeout` and `context.DeadlineExceeded` (it was the context's error, or one wrapping it, matching `context.DeadlineExceeded` only); so do `client.DialTunnel`, `client.ListenRouting`, and `client.GroupWrite` and `GroupRespond` over routing, which return these errors. A `routing.Conn.Send` whose deadline had passed when it came to the write returned the error of the write (`i/o timeout`, matching neither) and now matches both; it sends nothing, as before. The message starts with `knx: timeout:`. Who notices: code that compares the error with `==` (`err == context.DeadlineExceeded`), or that reads the message. Restore path: `errors.Is(err, context.DeadlineExceeded)`; a cancelled context still gives an error matching `context.Canceled` only.
- The key types `secure.Key`, `datasecure.Key` and `keyring.Key` print `(redacted)` with the verbs of `fmt` that call a method of the value: `%d`, `%o`, `%b`, `%c` and the others print it too (they printed the octets; `%v`, `%s`, `%x`, `%X`, `%q` and `%#v` print as in v0.12.0; `%p` and `%w` outside `fmt.Errorf` call none, LIMITATIONS.md). `encoding/json` writes a key as the string `"(redacted)"` (it wrote an array of 16 numbers), also inside `secure.Credentials`, `keyring.Backbone`, `keyring.Device` and `keyring.Keyring`; reading that JSON back into a key fails. `secure.Credentials`, `keyring.Backbone`, `keyring.Interface` and `keyring.Device` print with every verb of `fmt` as with `%v`, their keys and passwords `(redacted)` (`%d` printed their fields, the passwords of `Interface` and `Device` included). `encoding/json` writes the passwords of `keyring.Interface` and `keyring.Device` as `"(redacted)"`, an empty one as `""`, and their other fields as before; so inside a `keyring.Keyring`; read back, such a password is the text `(redacted)`. A struct of the caller's own that embeds a key type or one of these structs (rather than having it as a named field) takes its `Format` (and its `MarshalJSON`, where it has one), which print and write the embedded value only, also when the struct has a `String` method of its own. `*datasecure.Table` and `*secure.Session` print a summary without keys, `%#v` and `%d` too (they printed their fields, the keys included). Who notices: code that marshals a keyring, credentials or another value holding a key or password to JSON on purpose, or that prints one with `%d`. Restore path: marshal the fields it needs, for a key `k[:]` (base64) or `[16]byte(k)` (the array of numbers as before); for the passwords a type of its own with the same fields (`type plain keyring.Interface`, then `json.Marshal(plain(itf))`) or the `Password` field itself; a struct that embeds one of them names the field instead; print `k[:]`.
- `devmgmt.Conn.PropRead` and `PropWrite` discard the frames queued on the tunnel before they send their request, so a confirmation that arrived after an earlier request timed out is no longer taken for the answer (they returned it when it was for the same object, instance, property and start). A confirmation that arrives after the request was sent is still taken: cEMI device management carries no correlation. Who notices: an application that reads a property again after a read timed out, which now gets the answer to its new request; and one that reads other frames of the connection with `Tunnel().Receive` and leaves them queued across a `PropRead` or `PropWrite` (the call discarded those that were ahead of its answer before too, but now also when the call fails before sending). Restore path: none by option; read those frames with `Tunnel().Receive` before the call.

### Added

- `routing.WithMaxBusyCount(n)` and `server.WithRoutingMaxBusyCount(n)`: a ceiling on the busy counter N of the routing flow control, which sets the random extension of the pause after a ROUTING_BUSY (up to N × 50 ms), the reduced rate after it (a gap N + 1 times the normal one) and how long that lasts (N × 100 ms). 0, the default, leaves N unbounded, so the rate a deployment sees is unchanged; a negative value is `knx.ErrInvalidOption`.
- `Format` and `MarshalJSON` on `secure.Key`, `datasecure.Key`, `keyring.Key`, `keyring.Interface` and `keyring.Device`; `Format` on `secure.Credentials` and `keyring.Backbone`; `String` and `Format` on `*datasecure.Table` and `*secure.Session`.

### Documentation

- API.md: the calls that match `knx.ErrTimeout` and `context.DeadlineExceeded` at a deadline, the busy counter bound, what the key types and the table and session print. LIMITATIONS.md: the calls that return the context's error alone (`Receive`, `discovery`), the devmgmt confirmation that arrives after the next request, what the redaction does not cover. ERRORS.md: the `knx.ErrTimeout` row. SECURITY.md: the redaction, the busy counter limit with its option and tests. ARCHITECTURE.md and docs/IMPLEMENTATION-STATUS.md: the busy counter ceiling, deadlines, the devmgmt discard. TESTING.md: matrix row L7 for devmgmt. docs/api regenerated.

### Tests

- A late devmgmt confirmation followed by the next read of the same property; the busy counter ceiling in `internal/flowctl` (none, below, at, one over, far over, 1, negative, `MaxInt`) and through `routing.Conn` and the server, with and without the option; every `fmt` verb, `encoding/json` and `log/slog` of the key types, of the credentials and keyring entries with keys and passwords, of the values holding them and of a table and a session, and the verbs of v0.12.0 printing as before; the JSON fields of `keyring.Interface` and `keyring.Device` (with passwords, one empty, none; inside a `keyring.Keyring`) and the restore path through a type with the same fields; the deadline of `FeatureGet` and `FeatureSet` in each wait, of `tunnel.Dial` (CONNECT_RESPONSE, a dialer, the secure handshake over TCP and UDP; cancelled; the connect timeout), of `routing.Conn.Send` (the write, the pause, the turn; cancelled) and of `routing.Listen` with `WithSecure`.

---

## v0.12.0

**Date:** 2026-11-16
**Previous release:** v0.11.1

## Summary

Close, deadlines and ownership as the documents state them. After `Close` every call returns `knx.ErrClosed`, and a `client.Device` request that waits when the device or its client closes ends with it; a deadline in `client.GroupRead` and `tunnel.Conn.Send` gives an error matching `knx.ErrTimeout` and `context.DeadlineExceeded`; every consumer of a delivered telegram gets its own copy; keys and credentials print and log redacted. New: `tunnel.WithDialer`, `client.Client.DeviceWithToolKey`, `client.WithMaxPendingAnswers`, and a ceiling for the pause after a ROUTING_BUSY. `tunnel.Conn.Close` during a reconnection disconnects the channel the server opens for it.

## Changes

### Breaking

- After `Close`, `routing.Conn.Send` returns an error matching `knx.ErrClosed` and sends nothing (it returned the error of the closed socket). `server.Server.Send`, `GroupWrite` and `Transmit` return an error matching `knx.ErrClosed` and reach neither the `Subscribe` callbacks nor the virtual devices; `Transmit` leaves the group object as it was (they returned nil and distributed the telegram). `tunnel.Conn.FeatureGet` and `FeatureSet` return an error matching `knx.ErrClosed` (it matched `knx.ErrConnectionLost`). Who notices: an application that calls these after `Close`, in particular one that relied on `Server.Send` distributing to the taps and devices of a closed server. Restore path: none by option; call them before `Close`, or ignore `knx.ErrClosed` where a call after `Close` is expected.
- A `client.Device` request after `Device.Close` or `Client.Close` returns an error matching `knx.ErrClosed` and sends nothing (it went to the link and ended at its deadline). A request that waits for its answer or its turn when the device or the client closes returns at once with that error; `Device.Close` no longer waits for the request's deadline, and still ends the transport connection. Who notices: an application that closes a `Device` while a request runs and expected the request to complete. Restore path: let the request return before `Close`.
- An expired deadline of `client.GroupRead` gives an error matching `knx.ErrTimeout` and `context.DeadlineExceeded` (it matched `knx.ErrTimeout` only), also while its request waits for the link. `tunnel.Conn.Send` at a deadline, in any of its waits, gives an error matching both (it returned the context's error). Who notices: code that compares the error with `==` instead of `errors.Is`, or that tells a deadline from a timeout of the library by `knx.ErrTimeout`. Restore path: `errors.Is(err, context.DeadlineExceeded)` tells the deadline; a cancelled context still gives `context.Canceled` only.
- Each subscription, `OnTelegram` callback and read of a `client.Client` gets its own copy of a delivered `Telegram` (`Frame` and `Value.Data`); each `server.Server.Subscribe` callback gets its own copy of the frame, so what it changes no longer reaches the clients and devices. `cemi.NewGroupFrame` and `NewIndividualFrame` copy the TPDU. Who notices: code that changed a telegram in one consumer so that another sees it, a tap that edited the frame before the server distributed it, or a caller that changed the slice given to `NewGroupFrame` after the call. Restore path: none by option; share changes through the application's own state, and send a changed frame with `Server.Send`. Measured cost, this machine: `NewGroupFrame` one allocation more (8 octets); a telegram to one subscription none; to a subscription, a callback and a read 7 allocations, 168 octets; a server telegram 2 allocations, 72 octets per `Subscribe` callback; a `GroupWrite` through a tunnel 73 instead of 72 allocations.
- The key types `secure.Key`, `datasecure.Key` and `keyring.Key`, `secure.Credentials` and `keyring.Backbone`, `Interface` and `Device` print `(redacted)` for their keys and passwords with `%v`, `%s`, `%x`, `%q` and `%#v`, and log so with `log/slog`. Who notices: code that printed a key with `%x` or `%v` to show or store it. Restore path: `hex.EncodeToString(k[:])` or `fmt.Sprintf("%x", k[:])`.
- `tunnel.Conn.Close` during a reconnection waits up to 1 s (no longer than the rest of the connect timeout) for the CONNECT_RESPONSE in flight and sends a DISCONNECT_REQUEST for the channel it opened; the supervisor ends before `Close` decides whether to disconnect. Who notices: an application that closes a reconnecting tunnel whose server answers late: `Close` returns up to 1 s later. Restore path: call `Close` from another goroutine where it must not wait.

### Added

- `tunnel.WithDialer(func(ctx, network, address) (net.Conn, error))` supplies the TCP connection of a tunnel (`WithTCP`, or `WithSecure` without `WithUDP`), and with it of `devmgmt.Dial` and `client.DialTunnel`: the dialer gets "tcp4", the server's address and a context bounded by the connect timeout. Its error fails `Dial`, wrapped; a connection returned with an error is closed; no connection is `knx.ErrInvalidOption`, as are a UDP tunnel and `WithLocalAddr` with it. nil keeps the `net.Dialer`.
- `client.Client.DeviceWithToolKey(addr, key, opts...)` returns the `Device` secured with the tool key and the error when its Data Secure table cannot be made (`datasecure.NewTable` refuses a system clock before 2018-01-05); on an error it returns no `Device` and leaves an earlier `Device` of the address in place. A `Device` made with `client.WithToolKey` in that case returns the error from every request and sends nothing.
- `client.DefaultMaxPendingAnswers` (16) and `client.WithMaxPendingAnswers(n)`, 1 to 65536: the queue of the answers of a client with Data Secure to individually addressed requests. A value outside the range keeps the default.
- `routing.WithMaxBusyPause(d)` and `server.WithRoutingMaxBusyPause(d)`: a ceiling for the pause after a ROUTING_BUSY, the wait time and the random extension together, measured from the busy frame that starts or extends the pause. 0, the default, keeps the pause the frame asks for; a negative value is `knx.ErrInvalidOption`. The busy counter and the reduced rate after the pause are not changed.
- `String`, `GoString` and `LogValue` on `secure.Key`, `secure.Credentials`, `datasecure.Key`, `keyring.Key`, `keyring.Backbone`, `keyring.Interface` and `keyring.Device`; `LogValue` on `keyring.Keyring` (the project and the number of entries).

### Documentation

- LIMITATIONS.md: which calls match which sentinel at a deadline, the late devmgmt confirmation, `WithDialer` and the UDP socket, what the redaction covers (`%d` and `encoding/json` of a key still give its octets). ERRORS.md: the calls that return `knx.ErrClosed`, the deadlines that match `knx.ErrTimeout`. API.md: bounds of the answer queue and the busy pause, the deadline rule, ownership of delivered telegrams, `DeviceWithToolKey`, the redaction. ARCHITECTURE.md: `Close` during a reconnection, the busy pause ceiling, copies per consumer. SECURITY.md: the redaction, the two limits with their options and tests. TESTING.md: matrix rows L3 (D), L12 and L16 covered. docs/IMPLEMENTATION-STATUS.md: the busy pause ceiling and `Close` during a reconnection.

### Tests

- One test per type that every call after `Close` matches `knx.ErrClosed` and has no side effect, and that a `Device` request waiting at `Close` ends with it; deadline tests of `GroupRead` and of each wait of `tunnel.Conn.Send`; aliasing tests of the client's consumers, the server's taps and `NewGroupFrame`; `WithDialer` with a fault-injecting connection and every refusal; a tool key table that cannot be made; the answer queue at sizes from 1 to 65536 and out of range; the busy pause ceiling at, below and above its value; `Close` during a reconnection whose CONNECT_RESPONSE comes late; the redaction in `fmt` and `log/slog`. Benchmarks of `NewGroupFrame`, the client's delivery and the server's taps.

---

## v0.11.1

**Date:** 2026-11-15
**Previous release:** v0.11.0

## Summary

Lifecycle and timing of the tunnelling client, the routing connection, the group client and the server. Sends take turns that end with the caller's context; a tunnelling request keeps its sequence number until it is acknowledged; feature requests are acknowledged and repeated; the KNX IP Secure handshake follows the context of `Dial`; the timer synchronisation of secure routing always takes its whole window; reconnection waits are jittered; the loops that accept and read pause after an error; application callbacks that do not return normally are logged. No exported identifier is added, removed or changed.

## Changes

### Changed

- Secure routing: a timer synchronisation counts only when its whole window has passed. `routing.Listen` with `WithSecure` (and `client.ListenRouting`) returns the context's error and no `Conn` when its context ends inside the window, and closes its socket. `secure.RoutingTimer.Synchronize` then leaves the timer unsynchronised: `Authenticated` reports false, `Accept` refuses every frame, the router is not time keeper and no periodic notify is scheduled; a later `Synchronize` starts a new window. A server runs the synchronisation for its whole window whatever becomes of the context `Start` was called with; `Close` ends it.
- `routing.Conn.Send`, `tunnel.Conn.Send`, `FeatureGet` and `FeatureSet` take turns, and a call that waits for its turn returns when its context ends (the context's error) or the `Conn` closes (`knx.ErrClosed`). A turn that is free is taken as before.
- A client with `WithDataSecure` sends its answers to individually addressed requests (S-A_Sync_Res, the answer to a tool request) from one goroutine, in order, through a queue of 16. An answer that finds the queue full is dropped and logged at debug level; each send gets 5 s.
- `tunnel.Dial` with `WithSecure`: the KNX IP Secure handshake ends with the connect timeout or with the context of `Dial`, whichever is first. When the context ends first, by its deadline or by cancellation, `Dial` returns the context's error.
- `tunnel.WithReconnect`: each reconnection attempt waits a random time between half the backoff and the backoff (the backoff still starts at the minimum and doubles to the maximum), so that clients which lost the same server do not come back together.
- The server's accept and read loops, the reader of `routing.Conn`, and the UDP reads of the tunnelling client and of discovery pause after an error other than a closed socket: 5 ms, twice as long after each further error up to 1 s, 5 ms again after a success. `Close` ends a pause. The error is logged at debug level by the server and by `routing.Conn`.
- `client.Client.OnTelegram`, `server.Server.Subscribe` and the `OnChange` handler of a virtual device in a server: a callback that does not return normally is stopped where the library called it and logged at error level with its stack; the reader or the server goes on. The comments say what a callback may call and that it calls `Close` from another goroutine.
- `secure.RoutingTimer.Stop` waits for a notify the timer is sending, so `Close` of a `routing.Conn` or a server returns after it. `Stop` must not be called from the send function.

### Fixed

- `tunnel.Conn.Send` whose context ended between its TUNNELLING_REQUEST and the TUNNELLING_ACK returned without consuming the sequence number, although the server may have taken the frame; the next telegram then went out under the same number, which a server takes for a repetition. The request now stays outstanding: it is not repeated, and the next `Send` or feature call first waits for its acknowledgement, for what is left of the request timeout, before it sends under the next number. Without the acknowledgement the connection is lost (`knx.ErrConnectionLost`), as for a request that is not acknowledged twice.
- `tunnel.Conn.FeatureGet` and `FeatureSet` over UDP wrote the request once and advanced the sequence number at once. They now wait for the TUNNELLING_ACK, repeat the request once and consume the sequence number when it is acknowledged, like `Send`; a feature request that is not acknowledged twice loses the connection.
- A secure tunnel's keep alive timer was started again by the SESSION_STATUS that closes the session; it now stays stopped after `Close`.
- `server.Start` that refuses routing on a port other than the group's left the TCP listener it had opened; it now closes it.
- `server.Start` published the routing timer outside the server's lock; a `Close` that ran during `Start` could leave the timer running. The timer is now published with the sockets. `secure.RoutingTimer.Synchronize` read the time keeper state without the timer's lock.
- `dpt` 242.600 (xyY): `Encode` took a NaN in x, y or the brightness and encoded an unspecified value; it now returns `knx.ErrInvalidValue`, as the other float types do.

### Documentation

- SECURITY.md: a table of the resource limits with the test of each; what a secure router does when it hears no time keeper; the server's endpoint check as the code has it. OBSERVABILITY.md: every reason of `Metrics.OnDropped` (17, compared with the code by `TestDropReasonsDocumented`) and the log entry of a callback. LIMITATIONS.md: what calls return after `Close`, which sentinels an expired deadline matches, shared telegrams, no dialer option. ARCHITECTURE.md, API.md and ERRORS.md: waits, `Close`, callbacks and the sequence counter as the code has them. TESTING.md: the lifecycle contract matrix (L1–L16), how the tests wait, the allocation budgets, the command of the benchmarks. CONFORMANCE.md, OTFABRIC-CONVENTIONS.md and the comment of `internal/pbkdf2` no longer state superseded versions and gates.

### Tests

- Lifecycle contract tests for `tunnel.Conn`, `routing.Conn`, `client.Client`, `client.Device` and `server.Server`: concurrent `Close`, cancelled requests, acknowledgements of an earlier connection, callbacks that call the library or end it, construction failures with a count of the open descriptors.
- Allocation budgets for `knxnetip.ReadFrame`, `Parse`, `ParseDIBs` and `keyring.Parse` at their limits.
- The routing timer, the pauses of the loops and the reconnect jitter are tested on the clock of `testing/synctest`; several tests wait for an event where they slept.

### CI

- The nightly tier runs the tests with `GOARCH=386`. The release workflow builds, vets and tests otfabric/knxctl against the candidate before the tag is created.

---

## v0.11.0

**Date:** 2026-11-14
**Previous release:** v0.10.0

## Summary

Tighter state handling in KNX IP Secure, KNX Data Secure and the server: tool access sequence numbers, the receive replay state across restarts, secure session direction, secure routing repeats and timer synchronisation, the server's session and channel capacity, the tunnelling client's TCP writes and keyring input bounds.

## Changes

### Added

- `datasecure.Table.Senders`, `Table.ToolSequences` and `Table.SetToolSequence`: read and restore the last valid sequence number of each group sender and tool access peer. Persist them with `Table.Sequence` and restore them after a restart, or a recorded telegram is accepted again.
- `server.WithSecureAuthTimeout` and `server.DefaultSecureAuthTimeout` (10 s): a KNX IP Secure session or TCP connection of a secure server must authenticate within it.
- `Metrics.OnDropped` reasons `source_address` and `session_replaced`.

### Changed

- A secure server ends sessions and TCP connections that do not authenticate in time; frames before authentication no longer keep them open, and when all are taken a new one replaces the oldest that has not authenticated. The capacity check comes before the key agreement.
- On a secure server, a tunnel's telegrams carry only its own individual address as source; others are dropped with a negative L_Data.con.
- Secure routing timer synchronisation collects answers for the whole synchronisation window and uses the newest timer value; `routing.Listen` with `WithSecure` therefore takes the whole window (about 3.3 s at the default latency), and frames are accepted only after it. `secure.RoutingTimer.Next` returns strictly increasing values.
- The tunnelling client bounds every TCP write (plain and KNX IP Secure) by the request timeout: a server that stops reading ends the connection (`knx.ErrConnectionLost`) instead of blocking `Send`, the heartbeat and `Close`, and `Send` honours its context during the write. `Close` bounds its own writes by 1 s.
- `keyring.Load`, `LoadFile` and `Parse` refuse documents over 4 MiB, nested deeper than 64 levels or with more than 262144 elements as `knx.ErrMalformed` before the signature is checked; duplicate attributes, mismatched end tags and a latency outside 0..65535 ms are refused too. `LoadFile` reads through `Load`.
- `datasecure.AddSender` only raises a known sender's sequence number.
- Replies the server cannot encode are logged at debug level.
- The server's DISCONNECT_REQUEST for a connection opened in a UDP secure session is sent inside the session; the routing timer synchronisation runs under the server's WaitGroup, so `Close` waits for it.

### Fixed

- `datasecure.Table`: an S-A_Sync_Req whose sequence number is not above the sender's last tool access frame let that number be used again, so a repeated sync request with its tool access frame was answered (client surrogate, `mgmt.Responder`, the server's own device with `WithToolKey`). The sync request now opens its sequence number only when it is new.
- `secure.Session.Unwrap` accepted a SECURE_WRAPPER sealed by the session itself; it is now refused. The tunnelling client never picks the go-knx server's default serial number.
- Secure routing accepted the same SECURE_WRAPPER again within the latency tolerance; each is now accepted once.
- Secure routing timer synchronisation took the first matching answer, even an older one.
- The server replaced a live connection when all 255 channels were in use; such a request is now refused with E_NO_MORE_CONNECTIONS.
- An extended search answered a repeated DIB type once per repetition; each type is answered once. With more than 62 tunnelling addresses, TUNNELLING_INFO lists the first 62 slots and KNX_ADDRESSES the first 126 addresses, so the blocks encode.
- KNX IP Secure over UDP: the client drops unparsable or unexpected datagrams during the handshake instead of aborting it; the handshake timeout still applies.

### Documentation

- SECURITY.md, ARCHITECTURE.md, API.md, ERRORS.md, LIMITATIONS.md and OBSERVABILITY.md describe the new bounds, the persisted replay state, and that remote management of a secure server's own device stays plain without `WithToolKey`.

---

## v0.10.0

**Date:** 2026-11-08
**Previous release:** v0.9.0

## Summary

go-knx is validated against recorded traffic of physical devices: five weeks of a KNX TP1 house installation (1 150 094 frames, knx-datasets) and the live KNXnet/IP sessions of an ABB IP-Router IPR/S and an ABB IPS/S2.1 with a test client (Wireshark issue 14825), with Wireshark's KNX test captures. Every frame is decoded and encoded again byte for byte, compared with Wireshark 4.6.9 and with the dataset authors' own decode, and the management, client, discovery and server code is replayed against the recorded devices. Three defects the recordings show are fixed: discovery missed the ABB router, a repeated TP1 frame did not encode back, and the server's own device ended an idle transport connection without telling the peer.

## Changes

### Fixed

- `knxnetip.ParseDIBs` (and every search and description response): one optional block of a known type with another layout made the whole response fail to decode, so `discovery` did not see the device. An ABB IP-Router IPR/S sends a TUNNELLING_INFO block without the maximum APDU length and an 11-octet SECURED_SERVICE_FAMILIES block in its extended search responses (91 recorded; Wireshark marks both blocks malformed). Such an optional block is now kept as `knxnetip.UnknownDIB`, octets as sent, when the DEVICE_INFO block decodes; a malformed DEVICE_INFO or SUPP_SVC_FAMILIES block, or one in a response without DEVICE_INFO, still refuses the response.
- `cemi.TP1Frame` always wrote the "not repeated" bit: a repeated frame (control field 0x90, 0x9C) decoded by `cemi.ParseTP1` did not encode back to its octets, and the server's busmonitor connections saw a repeated L_Data.ind (from routing) as a first transmission. `TP1Frame` now takes the repeat flag from an L_Data.ind that reports a repeated frame; requests are first transmissions as before. 6 414 repeated frames recorded on the TP1 line now encode back.
- `mgmt.Responder` (the server's own device) ended a transport connection idle for 6 s silently. `Repeat` now returns a T_Disconnect to the peer, as 75 devices of the recorded TP1 line do 5 to 13 s after a T_Connect that no data follows. The server sends it once a second, as it sends repetitions.

### Added

- `testdata/captures`: the recordings, byte-identical, with SHA256SUMS, a manifest (provenance, evidence class, go-knx's and the oracles' counts) and a README. `make captures-verify` (in CI), `captures-fetch`, `captures-extended` (nightly: every TP1 frame against the CSV exports) and `captures-generate`.
- Capture tests in `cemi`, `knxnetip`, `discovery`, `secure`, `datasecure`, `mgmt`, `client`, `server` and `internal/capture`; fuzz seeds from the recordings for `cemi.ParseTP1`, `apdu.Parse` and `knxnetip.Parse`. `FuzzParseTP1` now requires a byte-exact round trip, repeat flag included.

### Documentation

- testdata/captures/README.md: sources, terms, evidence classes, comparison rules, results and the classified differences (unsupported memory and ADC services, link-layer repetitions acknowledged again, cEMI transport layer messages and remote diagnosis kept unknown, the router's configuration in the server replay).
- INTEROPERABILITY.md, LIMITATIONS.md, TESTING.md, docs/IMPLEMENTATION-STATUS.md and README describe the recorded-traffic evidence and its limits. No device was tested live.

---

## v0.9.0

**Date:** 2026-11-07
**Previous release:** v0.8.2

## Summary

The server's own device now repeats an answer in a transport connection that the peer misses, as the KNX transport layer does: Calimero tools lost one now and then and timed out. The interop suite pins knx-interop v0.9.2, in which knxd runs its TCP tunnelling server, and tests go-knx's TCP client against knxd.

## Changes

### Added

- `mgmt.Responder.Repeat`: the frames a responder must send again at a time: an answer in a transport connection not acknowledged within 3 s. The server calls it once a second.

### Changed

- The interop suite pins the knx-interop v0.9.2 images (xknx, KNXUltimate and cB-Sigma knx by digest; Calimero and knxd built from the tag), and `make interop-images`, `make interop-matrix` and the Interop workflow default to that tag.
- `interop/`: `TestGoKNXClientTCPKnxd` runs go-knx's TCP tunnel against knxd's TCP tunnelling server: connect, a confirmed write seen by xknx, a write of xknx received, a read answered by xknx.

### Fixed

- `mgmt.Responder` (the server's own device): an answer in a transport connection was sent once. When the peer missed it, the responder answered the peer's next request with the same sequence number, which the peer took for a repetition, and the peer timed out. The responder now repeats an answer that is not acknowledged within 3 s, or that the peer refuses with T_NAK, at most three times, then ends the connection, as the KNX transport layer does. Calimero tools 3.0-M1 misses an answer that closely follows the T_Ack now and then: the Interop workflow failed on Calimero tools' tool access read in a transport connection ("timeout waiting for data response"). In 40 runs of that read against a server that made Calimero miss answers more often, 6 failed without the repetition and none with it.

### Documentation

- INTEROPERABILITY.md: results of knx-interop v0.9.2. Matrix: 609 pass, 13 known differences of other stacks, 110 unsupported, 0 fail; with go-knx in a role, 456 pass (446 before), 2 known differences, 34 unsupported. `make interop`: 72 of 72 pass. go-knx's TCP client passes against knxd's TCP server in both the matrix and `interop/`.
- README and docs/IMPLEMENTATION-STATUS.md name knx-interop v0.9.2.

---

## v0.8.2

**Date:** 2026-11-07
**Previous release:** v0.8.1

## Summary

Documentation only: the package comments of `server` and `datasecure` (shown on pkg.go.dev) described the first releases. The code is unchanged.

## Changes

### Documentation

- `server`: the package comment said busmonitor, device management connections, KNXnet/IP over TCP, tunnelling feature services and KNX IP Secure were not implemented. It now lists what the server does: tunnelling over UDP and TCP, busmonitor, feature services, local and remote device management (with tool access), routing flow control, KNX IP Secure tunnelling and routing. Only raw tunnelling is refused.
- `datasecure`: the package comment said S-A_Sync and tool keys were not implemented. It now says point to point security with a tool key is implemented, and that device-to-device link keys and FDSK are not.

---

## v0.8.1

**Date:** 2026-11-07
**Previous release:** v0.8.0

## Summary

The interop suite pins knx-interop v0.9.1 (contract 1.6) and tests go-knx against a fifth independent implementation, cB-Sigma knx with its simulator knx-sim. The library is unchanged.

## Changes

### Changed

- The interop suite pins the knx-interop v0.9.1 images (xknx 4.1.1, KNXUltimate 6.3.2, cB-Sigma knx v0.2.0 by digest; Calimero and knxd built from the tag), and `make interop-images` and `make interop-matrix` default to that tag.
- cB-Sigma knx is a client of go-knx's server in `interop/` (plain and over TCP, busmonitor, KNX IP Secure, Data Secure).
- `interop/node` implements the contract 1.6 `keyring` operation, so the matrix's offline keyring checks include go-knx.

### Fixed

- `TestChaosExactlyOnce` failed now and then in CI ("write 28 without chaos: … reconnecting"): its clean-path writes started while datagrams delayed by the chaos proxy (up to 4 x its 15 ms delay) were still in flight. One of them can be a DISCONNECT_REQUEST of the channel number the server gave the reconnected client again, which the client rightly obeys. The test now waits for them to land. No library change.

### Documentation

- INTEROPERABILITY.md: results of knx-interop v0.9.0 (v0.9.1 changes only the cbsigma capabilities document; `make interop` re-run against the v0.9.1 images). go-knx against cB-Sigma knx-sim's fault switches (replayed and tampered secure wrappers, a session closed by the gateway, an idle session past 60 s, repeated indications, missing acknowledgements) and its router's ROUTING_BUSY and ROUTING_LOST_MESSAGE: all pass. LIMITATIONS.md: the routing client's flow control is now checked against a third-party router.
- README, SECURITY.md, CONTRIBUTING.md, docs/IMPLEMENTATION-STATUS.md and docs/standards/SPECIFICATIONS.md name the current peers and versions, and the upstream reports from the knx-interop sim suite.

---

## v0.8.0

**Date:** 2026-11-06
**Previous release:** v0.7.0

## Summary

Gaps found by comparing go-knx with xknx 4.1.1 (otfabric/knx-interop#19): routing flow control, TCP frame resynchronisation, a foreign-channel DISCONNECT_REQUEST, KNX IP Secure session timers, PropertyDescription and 30 more datapoint types.

**Upgrade notes:** `mgmt.Description.Type` is now `mgmt.PDT` (was `uint8`), and `Description` has an `Object` field: code that assigns a typed `uint8` to `Type` needs a conversion. A go-knx server now ends KNX IP Secure sessions idle for 60 s (was the 120 s connection alive time; `server.WithSecureSessionTimeout`). Routing senders are paced at the configured rate instead of in bursts, so a burst of indications now takes rate-limited time.

## Changes

### Added

- `client.Device.PropertyDescription` (A_PropertyDescription_Read), connectionless, connected and with the tool key. `mgmt.PDT` with the property datatypes, `Size` and `String`; `mgmt.ParseDescription`, `mgmt.DescriptionReadTPDU`, `Description.Data`, `TPDU`, `ReadLevel`, `WriteLevel`.
- Datapoint types 5.100, 15.000, 20.107, 21.002, 21.100-21.106, 21.601, 21.1000, 21.1001, 21.1010, 21.1200, 21.1201, 22.100, 22.101, 22.103, 22.1000, 22.1010, 27.001, 217.001, 222.100, 222.101, 234.001, 234.002, 275.100, 275.101, with the values `AccessData`, `OnOffInfo`, `Version` and `RoomSetpoints`. The new encodings decode to the same values in xknx 4.1.1.
- `server.WithSecureSessionTimeout` (default 60 s, `DefaultSecureSessionTimeout`) and `tunnel.WithSessionKeepAlive` (default 30 s, `DefaultSessionKeepAlive`).

### Changed

- The tunnel client sends its KNX IP Secure keep alive after 30 s idle (was a fixed 45 s).
- The server queues its outgoing routing indications (bounded by `WithQueueSize`) and paces them, instead of dropping what exceeded the rate; a full queue is still counted as `OnDropped("routing_rate")`.

### Fixed

- Routing flow control (Routing, ROUTING_BUSY): the client only waited out the last busy frame's wait time and could send 50 indications back to back; the server ignored ROUTING_BUSY. Both now count busy frames (more than 10 ms apart, the first included), wait the wait time plus a random 0..N x 50 ms, slow down afterwards and keep a minimum gap of 1/rate between indications.
- The server closed a TCP connection, and the client a KNX IP Secure tunnel over TCP, on one frame whose body did not parse, although its valid header framed it. Such a frame is now dropped and the connection kept.
- The server freed a TCP connection's slot of its connection limit only after closing the socket, so a client that saw the close could still be refused for a moment (`TestHostileTCP` failed now and then in CI). The slot is now freed first.
- The tunnel client ignored a DISCONNECT_REQUEST for another channel; it now answers E_CONNECTION_ID and keeps the tunnel.
- The server expired idle KNX IP Secure sessions after the 120 s tunnelling alive time instead of the 60 s session timeout.

### Documentation

- `tunnel.Conn.Send` and ERRORS.md: a frame lost with the tunnel is not resent after a reconnect; the caller decides whether to repeat it.

---

## v0.7.0

**Date:** 2026-11-05
**Previous release:** v0.6.0

## Summary

Bounds for every call that waits for a peer or collects its answers. Found while hardening knxctl, which had to work around them. API.md has a new Bounds section.

**Upgrade notes:** `GroupReadAll` and `Search` now stop at a limit (1000 responses, 256 servers): raise it with `WithMaxResponses` or `WithMaxResults`. devmgmt calls without a context deadline now end after 3 s.

## Changes

### Added

- `client.WithMaxResponses`, `client.DefaultMaxResponses`, `discovery.WithMaxResults`, `discovery.DefaultMaxResults`, `devmgmt.DefaultTimeout`, `client.MaxPropertyData`.

### Fixed

- `discovery.Search` kept every distinct answer, so a flood of SEARCH_RESPONSEs grew memory for the whole timeout. It now returns once it has `DefaultMaxResults` servers (`WithMaxResults`).
- `client.GroupReadAll` kept every response. It now returns once it has `DefaultMaxResponses` (`WithMaxResponses`).
- devmgmt `PropRead`/`PropWrite` waited as long as the context lived. A server that acknowledged the request and never confirmed it blocked a caller without a deadline for ever. They now end after `DefaultTimeout` with `knx.ErrTimeout`.
- `client.Device` reported a cancelled context as `knx.ErrTimeout` ("no answer"). It now returns an error matching `context.Canceled`. An expired deadline still matches `knx.ErrTimeout` and now also `context.DeadlineExceeded`.
- `tunnel.Conn.Send` (and devmgmt, client over a tunnel): a frame too long for a KNXnet/IP datagram, or too long once wrapped by KNX IP Secure, was counted as a failed write. The connection was torn down (or reconnected) and the caller got `knx.ErrConnectionLost`. It now returns `knx.ErrInvalidValue`, sends nothing and keeps the connection.
- `client.Device.PropertyWrite` refuses data over `MaxPropertyData` (250 octets) before sending.

---

## v0.6.0

**Date:** 2026-11-04
**Previous release:** v0.5.2

## Summary

Static analysis (gosec, opengrep) at low/low is clean: every finding was fixed in the code, none was recorded as accepted. The work found defects where lengths and counters wrapped, and new hostile-peer, chaos and fuzz tests found a server defect on reconnects and a spoofing gap. Go 1.26 is now the minimum version.

**Upgrade notes:** Go 1.26 or later. No API signatures changed. See Changed for the stricter behaviour of the server and client.

## Changes

### Fixed

- `server`: a repeated CONNECT_REQUEST from the same endpoints (a client reconnecting from its socket, e.g. `tunnel.WithReconnect`) got its old channel with stale sequence counters. The client's first telegram was then acknowledged as a repetition and dropped, and the server's next request was ignored. The connection now restarts at sequence 0 and keeps its channel and individual address. Frames still queued for the old connection are dropped.
- `server`: frames of a channel (TUNNELLING_REQUEST/ACK, CONNECTIONSTATE_REQUEST, DISCONNECT_REQUEST) were accepted from any port of the client's IP address. They are now accepted only from the connection's recorded control or data endpoint, address and port.
- `discovery`, `tunnel` (Windows): a datagram larger than the receive buffer (WSAEMSGSIZE), or an ICMP port unreachable reported on the next read (WSAECONNRESET), ended `Search`, `Describe` or a secure tunnel's handshake with an error. It is now dropped and reading continues until the deadline. Found by the new hostile tests on the Windows runner.
- `tunnel`: `Send` could return a bare "use of closed network connection" error. It now returns an error matching `knx.ErrClosed` or `knx.ErrConnectionLost`, with the cause wrapped.
- `knxnetip`: structure lengths that do not fit their length octet (a DIB, CRI, CRD or SRP of 256 octets or more) wrapped modulo 256, and the wrapped frame decoded as different structures. `Marshal` and `Append` now return `ErrInvalidValue`. `AppendTo` and `AppendHeader` write the length 0, which every decoder refuses.
- `knxnetip`: `AppendHeader` wrapped a total length above 65535, for example to 6.
- `secure`: the routing timer wrapped at 48 bits. A TIMER_NOTIFY at 2^48−1 set it back to a few milliseconds, after which peers refused every frame. It now saturates.
- `secure`: the TIMER_NOTIFY message tag, which the time keeper's answer must echo, and the notify delay came from math/rand. They now come from crypto/rand.
- `secure`: `Open` refuses a wrapper longer than `knxnetip.MaxFrameLen`. Before, the length in the first CCM block wrapped.
- `mgmt`: the maximum element count of a property description is 12 bits on the wire and was masked, so 4096 was described as 0. It now saturates at 4095.
- `internal/mcast` (macOS, BSD): a multicast TTL of 256 or more wrapped to 0. It is refused (the public options already limit it to 1..255).
- `datasecure`: `NewTable` with the system clock before the sequence epoch (2018-01-05) now gives a clear error.
- `interop/node`: `--object`, `--pid`, `--start` and `--count` out of range were truncated (`--pid 300` read PID 44). They are refused.

### Changed

- Go 1.26 minimum (CI on 1.26 and 1.27), `go fix` applied.
- Tests: fuzz targets for secure, datasecure, keyring, mgmt, the server (UDP datagrams and TCP stream) and the tunnel client. New e2e suites for hostile peers and deterministic chaos. See TESTING.md.
- knx-interop v0.7.1 images (same contract 1.4), shared workflows v3.3.1.

---

## v0.5.2

**Date:** 2026-10-31
**Previous release:** v0.5.1

### Changed

- Policy 1.2: build output in `bin/` and `release/`, a per-package coverage floor, and more tests and CI. No change in behaviour.

---

## v0.5.1

**Date:** 2026-10-31
**Previous release:** v0.5.0

## Summary

`server` with an ephemeral port and TCP starts on Windows.

**Upgrade notes:** none.

## Changes

### Fixed

- `server`: with port 0 and TCP the server could fail with "no port free for UDP and TCP" on Windows, where ephemeral UDP ports can fall in a range reserved for TCP. It now takes the TCP port first.

---

## v0.5.0

**Date:** 2026-10-30
**Previous release:** v0.4.2

## Summary

Remote device management over the KNX network, and KNX Data Secure point
to point with tool access: a tool reads and writes a device's properties
secured with the device's tool key, and go-knx's server is such a device.
Implemented from public descriptions and xknx (MIT), verified for
interoperability with Calimero tools and xknx, not for conformance.

## Added

- `mgmt`: the remote property services (A_PropertyValue_Read, _Write,
  _Response; A_PropertyDescription_Read and _Response;
  A_DeviceDescriptor_Read type 0) and `mgmt.Responder`, the device side:
  connectionless and in one transport connection at a time (T_Connect,
  numbered data with T_ACK, repetitions, T_Disconnect), secured with
  `Security` (the device's tool key): only S-A_Sync and S-A_Data with tool
  access are answered.
- `client.Device`: remote management of one device through the client's
  link (`PropertyRead`, `PropertyElements`, `PropertyWrite`,
  `DescriptorRead`); `client.Connected()` for a transport connection
  (acknowledgements, repetitions, reconnect after the device's idle
  timeout); `client.WithToolKey`, or the tool key in the client's Data
  Secure table, secures it (S-A_Sync, then S-A_Data with tool access).
- `datasecure.Table`, tool side: `SyncRequest`, `OpenSyncResponse`,
  `SealToolRequest`, `OpenToolResponse`, `ToolKey`; device side
  `RespondTPCI` (the S-A_Sync_Res numbered in a transport connection).
- `server`: the server's own device answers remote device management at
  its individual address (the device, router and KNXnet/IP parameter
  objects, with property descriptions); `server.WithToolKey` secures it
  and adds a security object (type 17, security mode on). The friendly
  name is writable, locally (M_PropWrite) and remotely.
- `interop/node`: container contract 1.4 (`remote-property`, `server
  --tool-access`).

## Changes

- Tool access is authenticated by the tool key alone: any tool that has
  it may synchronise with a device, and tool access sequence numbers are
  kept per peer apart from the group senders (before, an S-A_Sync_Req from
  a sender missing from the table was refused).
- The interop suite pins knx-interop v0.6.0 (contract 1.4).

## Interoperability

knx-interop v0.6.0 matrix with go-knx's node: 448 pass, 7 known
differences, 0 fail.

- Calimero tools 3.0-M1 → go-knx's device: property read (connectionless
  and in a connection), write, description, device information, plain and
  with tool access; plain access to the secured device is refused.
- xknx 4.0.0 → go-knx's device: read and write in a transport connection.
- go-knx → Calimero server 3.0-M1's device: read (connectionless and in a
  connection) and write. Calimero server has no tool key access, so the
  secured tool side of go-knx is verified against go-knx only.
- Calimero tools computes the Data Secure MAC over the source address it
  sends (0.0.0 unless given its address with `-k`), which a tunnelling
  server replaces; go-knx sets the tunnel address.

---

## v0.4.2

**Date:** 2026-10-30
**Previous release:** v0.4.1

## Changes

- go-knx now owns its interop adapter: `interop/node` implements the
  knx-interop container contract 1.3 on the library itself (server and
  client roles, KNX IP Secure, Data Secure, the surrogate role, secure
  routing). knx-interop v0.5.0 tests third-party stacks only and takes a
  system under test as an external adapter.
- `make interop-matrix` runs the knx-interop v0.5.0 matrix with go-knx's
  node as an external adapter (gate: go-knx); the Interop workflow runs it
  and publishes the report.
- The interop suite pins knx-interop v0.5.0.

---

## v0.4.1

**Date:** 2026-10-30
**Previous release:** v0.4.0

## Changes

- The interop suite pins knx-interop v0.4.0 (container contract 1.3: secure
  sessions over UDP, the servers' secure routing, Calimero tools' Data
  Secure through go-knx as the surrogate; full matrix 423 pass, 0 fail).
- server: with listen port 0 and TCP on, the server now finds a port free
  for both UDP and TCP; before, TCP was disabled (with a warning) when the
  ephemeral UDP port was taken for TCP.
- README badges as in the sibling libraries.

---

## v0.4.0

**Date:** 2026-10-30
**Previous release:** v0.3.1

## Summary

The KNX Secure gaps of v0.3.0 closed: S-A_Sync and the surrogate role,
so that Calimero tools can send Data Secure telegrams to go-knx; secure
sessions over UDP; secure routing in the server.

## Added

- `datasecure`: S-A_Sync request and response (`SyncRequest`,
  `OpenSyncRequest`, `SyncResponse`, `OpenSyncResponse`), verified against
  the Application Layer Annex C examples (as reproduced by xknx's open
  work) and a Calimero capture; tool keys in the table (`SetToolKey`,
  `Respond`, `OpenTool`, `SealTool`); `keyring.DataSecure` loads the
  devices' tool keys.
- `client`: with Data Secure, the client answers S-A_Sync and group object
  diagnostics addressed to it as the surrogate of a secured group: it
  sends the group telegram for the tool and delivers it to its own
  subscribers too.
- `tunnel.WithUDP`: KNX IP Secure sessions over UDP; `server.WithSecure`
  serves them (sessions bound to the client's address, idle sessions end).
- `server.WithSecureRouting`: the server's routing with the backbone key
  (timer synchronisation, plain routing frames dropped, Security in the
  secured services DIB).
- `apdu`: A_FunctionPropertyExt_Command/_StateRead/_StateResponse.

## Interoperability

Verified by hand: Calimero tools → go-knx Data Secure through the
surrogate over secure routing; secure sessions over UDP with Calimero
tools and Calimero server (also device management); the server's secure
routing with xknx and Calimero tools. Automated in knx-interop's next
contract version.

---

## v0.3.1

**Date:** 2026-10-30
**Previous release:** v0.3.0

## Changes

- The interop suite pins knx-interop v0.3.0 (container contract 1.2) and
  tests KNX Secure with its public test profile: xknx and Calimero tools
  open secure sessions to go-knx's secure server (bound user addresses,
  write, read, Data Secure decrypted with the profile key, device
  management as user 1), and go-knx's secure client works against
  Calimero's secure server (write seen and Data Secure decrypted by xknx,
  device management, plain connection refused). No library changes.

---

## v0.3.0

**Date:** 2026-10-30
**Previous release:** v0.2.1

## Summary

KNX IP Secure and KNX Data Secure, implemented from public sources (xknx's
MIT implementation and the KNX keyring article; the application notes
were not available) and verified for interoperability with xknx 4.0.0 and
Calimero 3.0-M1. This is not a claim of conformance or certification.

## Added

- `secure`: key derivations, AES-CCM sealing of SECURE_WRAPPER, session
  handshake (X25519, SESSION_RESPONSE and SESSION_AUTHENTICATE MACs),
  sessions with replay protection, TIMER_NOTIFY and the secure routing
  timer (time keeper and follower).
- `tunnel.WithSecure`: secure tunnelling over TCP, with keep alive and
  verification of the server's device authentication code.
- `server.WithSecure`: a secure KNXnet/IP server — secure sessions, users
  bound to tunnelling addresses, device management for user 1, plain
  connections refused, Security family and secured services DIB.
- `routing.WithSecure`: secure routing with the backbone key.
- `datasecure`: S-A_Data for group communication and the security tables;
  `client.WithDataSecure` and `Telegram.Secure`.
- `keyring`: ETS keyrings — signature check, decryption, lookups,
  credentials, Data Secure tables, writing test keyrings.

## Not included

- Data Secure S-A_Sync and point to point security; secure sessions over
  UDP; secure routing in the server.

## Interoperability

Verified by hand (INTEROPERABILITY.md): secure tunnelling with xknx and
Calimero tools as clients and Calimero server as server, secure device
management with Calimero, secure routing both ways with xknx and
Calimero tools, Data Secure both ways with xknx and from go-knx to
Calimero tools. Calimero tools cannot yet send Data Secure telegrams to
go-knx (they need S-A_Sync).

---

## v0.2.1

**Date:** 2026-10-29
**Previous release:** v0.2.0

## Changes

- The interop suite pins knx-interop v0.2.0 (container contract 1.1) and
  tests more of the server against independent clients: xknx and Calimero
  tools over TCP (write, read), Calimero tools' device management (serial
  number) and busmonitor (a telegram of the server, decoded from the TP1
  frame). No library changes.

---

## v0.2.0

**Date:** 2026-10-29
**Previous release:** v0.1.1

## Summary

KNXnet/IP over TCP, tunnelling feature services, device management and
busmonitor, in the client and in the server.

## Additions

- **TCP** (KNXnet/IP core v2): `tunnel.WithTCP()`; the server accepts TCP
  on its port (`server.WithTCP`, default on) and announces core v2 and
  tunnelling v2. No TUNNELLING_ACKs over TCP; connections end with their
  TCP connection.
- **Tunnelling feature services** (v2): `Conn.FeatureGet`,
  `Conn.FeatureSet`; the server answers supported and active EMI type,
  device descriptor, bus connection status, manufacturer code, individual
  address, maximum APDU length and the info service switch.
- **Device management**: package `devmgmt` (`PropRead`, `PropElements`,
  `PropWrite`, `PropertyError`), `tunnel.WithDeviceManagement`; the server
  answers M_PropRead.req for its device, router and KNXnet/IP parameter
  objects, including the interface object list tools address objects by.
- **Busmonitor**: `tunnel.WithLayer(knxnetip.TunnelBusmonitor)` receives
  L_Busmon.ind; `cemi.TP1Frame` and `cemi.ParseTP1` (fuzzed) encode and
  decode TP1 standard frames with the check octet. The server sends
  L_Busmon.ind to busmonitor connections; busmonitor and link layer
  tunnelling exclude each other unless `server.WithConcurrentBusmonitor`.

## Fixes

- **Search request parameter types** of SEARCH_REQUEST_EXTENDED were one
  too high (`knxnetip.SRPProgrammingMode` was 0x02 and so on). They are now
  0x00 invalid, 0x01 programming mode, 0x02 MAC address, 0x03 service,
  0x04 request DIBs, as Calimero and xknx define them. Found because xknx's
  describe, once the server announced core v2, sends an extended search
  with "request DIBs" (0x04), which the server took for "select by
  service" and did not answer.
- Feature frames of the server consume the client's receive sequence
  number (found with the new feature services).

## Verification

go-knx's interop suite against knx-interop v0.1.0 images: TCP tunnel and
feature services, device management (UDP, TCP) against calimero-server
3.0-M1; busmonitor against knxd 0.14.73 (TP1 frames and check octets of
knxd decoded). By hand: Calimero tools over TCP, `get --local` and
`monitor` against the go-knx server.

---

## v0.1.1

**Date:** 2026-10-29
**Previous release:** v0.1.0

## Changes

- The interop suite pins knx-interop v0.1.0: the xknx and KNXUltimate
  images by digest from GHCR; the Calimero and knxd images (GPL binaries,
  never published) built from the v0.1.0 tag. No library changes.

---

## v0.1.0

**Date:** 2026-10-29
**Previous release:** none

## Summary

The first release: KNX addresses, KNXnet/IP frames, cEMI, TPCI/APCI and
209 datapoint subtypes; discovery; a tunnelling client over UDP with
retransmission, heartbeats, NAT and reconnection; routing; group
communication; and a KNXnet/IP server with virtual devices.
Interoperability verified both ways against Calimero 3.0-M1 and knxd
0.14.73, and against xknx 4.0.0 and KNXUltimate 6.3.1 as clients and
routing peers, in the knx-interop matrix and this repository's interop
suite (amd64 and arm64). Coverage 97.7 %.

Fixes found by the interoperability tests: route back data endpoints for
NAT clients, a default routing source address (routers drop 0.0.0), ACK
status handling, write deadlines on multicast sends, ordering of
disconnect metrics and responses.

## Not included

KNXnet/IP over TCP, tunnelling feature services, device management
connections, busmonitor, KNX IP Secure, KNX Data Secure.

---
