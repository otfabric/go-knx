# Testing go-knx

| Layer | Where | Run with |
|---|---|---|
| Unit tests (codecs, state machines, server, client, devices) | `*_test.go` in every package | `make test` |
| Recorded traffic | `testdata/captures` (README there): a KNX TP1 installation (knx-datasets, 1 150 094 frames), the live KNXnet/IP sessions of an ABB IP-Router IPR/S and IPS/S2.1 (Wireshark issue 14825, 46 059 frames with Wireshark's test captures), Wireshark's KNX test captures; decoded and encoded again byte for byte, compared with Wireshark 4.6.9 and the dataset authors' decode; replayed through `mgmt.Responder`, `client.Device`, discovery and the server; read by `internal/capture` | `make test`; `make captures-verify` (SHA256SUMS); `make captures-extended` (every TP1 frame against the CSV exports, fetched); `make captures-generate` (manifest, needs tshark) |
| Golden frames | `knxnetip/testdata/frames.json` (45 frames built from the frame structures, not copied from a specification or capture) | `make test` |
| DPT reference vectors | `dpt/testdata/xknx_vectors.json` (computed with xknx 4.0.0; known differences in `dpt/xknx_test.go`) | `make test` |
| KNX master data | `dpt/masterdata_gen.go`, generated from the file pinned in `dpt/masterdata.lock`: `TestMasterDataLock`, `TestMasterDataCoverage` (every subtype registered or listed with a reason), `TestRegistryAgainstMasterData` (sizes, names, enumeration values), `TestLayoutsAgainstMasterData` (field boundaries and reserved bits of every layout), `TestBitSetFlags` and `TestBitSetFlagsRoundTrip` (the named bits of every bit set); the generator in `internal/cmd/gendpt` is tested on its own sample file | `make test`; `make generate-check` (regenerates from the pinned file, fails on drift; in CI with the file cached by the lock's hash, seeded on main by `masterdata-check.yml`); `make masterdata-check` (network); weekly in `masterdata-check.yml` |
| Fuzz tests | `FuzzXxx` in knxnetip, cemi, apdu, dpt and the root package (codecs); secure (session and wrapper frames), datasecure (S-A_Data, sync, tool access), keyring (parse), mgmt (responder, property description), server (UDP datagrams and TCP stream) and tunnel (client receive path) | `make fuzz FUZZTIME=30s` |
| End-to-end over loopback sockets | `e2e/` | `make e2e` |
| Hostile peers | `e2e/hostile_test.go`: noise, CONNECT floods, sequence replay, spoofed channel frames, stalled and lying TCP peers, forged and replayed secure frames, a garbage-answering server for the client, discovery against garbage | `make e2e` |
| Deterministic chaos | `e2e/chaos_test.go`: a seeded UDP proxy that drops, duplicates, reorders and delays datagrams; writes are delivered at most once, and the client reconnects after a black hole | `make e2e` |
| Multicast (discovery, routing) | tests gated on a working multicast loopback; `KNX_REQUIRE_MULTICAST=1` turns the skip into a failure (Linux CI) | `make test-multicast` |
| Interoperability | `interop/` (build tag `interop`); knx-interop's matrix with `interop/node` | `make interop`, `make interop-matrix` |
| Benchmarks | `bench_test.go` files, server benchmarks | `make bench` |
| Lifecycle contracts | `lifecycle_test.go` in tunnel, routing, client and server ([matrix](#lifecycle-contract-matrix)) | `make test` |
| Allocation budgets | `knxnetip/budget_test.go`, `keyring/budget_test.go`, `server/alloc_internal_test.go` ([below](#allocation-budgets)) | `make test` |
| The logger and metrics on the server's goroutines (policy 1.8, row C10) | `server/observers_test.go`: a `knx.Logger` that panics or calls `runtime.Goexit` on the UDP read loop, a `knx.Metrics` method that calls `runtime.Goexit` there, a logger that fails on each TCP connection (more than the TCP limit, one after another), a Goexit on the janitor, and `Close` while a worker exits; the server serves on in each and `Close` ends every goroutine; `internal/guard` `TestLogger` | `make test` |
| Decisions, observers and shares off the UDP read loop (policy 1.8, rows C1, C5, C7) | `server/telegramlane_test.go`: while a `TelegramAuthorizer` holds a tunnel's telegram, that tunnel's next telegrams are acknowledged and wait, one past the lane's 4 gets a negative L_Data.con, another tunnel is served, a description and a connect are answered, and released the held telegrams are distributed and confirmed in order (C1, C5); the same for a routing sender, whose indication past the lane is discarded and counted while another sender's is decided; a telegram decision past its deadline refuses, over UDP and TCP (C7); a logger, metrics and event hook that block hold no client; a host with 4 tunnels sending at once through a quick decision gets no refusal, and one that opens 4 connections one after another through a connect decision gets none either (guards that pass at v0.17.1 too). `server/connectshare_internal_test.go`: a source's connect past its share of the connect decisions is refused at once while another source is asked; `TestSourceOf`. `server/report_internal_test.go`: reports past the reporter's queue are dropped, counted and reported (`reports`) | `make test` |
| The connect decision over UDP (policy 1.8, rows C1, C5, C7) | `server/connectdecision_test.go`: while a connect is decided an established tunnel's telegrams are acknowledged and confirmed and its heartbeat and a description request are answered (C1); with every decision taken, by 8 sources, the next connect is refused with E_NO_MORE_CONNECTIONS at once, without asking (C5, `server/connectshare_internal_test.go`); a decision past its deadline is not answered and opens no connection, over UDP and TCP (C7) | `make test` |
| Security-event capacity (policy 1.11, OBS-R03) | `internal/report`: `TestReporterSecurityApartFromOrdinary` (a blocked logger, then a blocked ordinary metric, with the ordinary queue overflowing: the security facts are delivered and only the ordinary counter moves), `TestReporterSecurityFlood` (a flood of security facts with the security consumer blocked: the caller never waits, no goroutine is added, the drops are counted for the security lane only and announced once it caught up, the ordinary lane is served meanwhile), `TestReporterStopAbandonsBothLanes` (shutdown with both lanes blocked), `TestReporterNopMetrics`; `server/callback_isolation_test.go`: `TestSecurityMetricsApartFromOrdinary` (a tunnel's connection reaches `OnConnect` while `OnFrameReceived` blocks and the ordinary queue overflows), `TestEventsQueueApartFromLogEntries` (an event is delivered behind a blocked logger with a full queue); `server/report_internal_test.go`: `TestReportsDropped` | `make test` |
| Decision points and events of the server | `server/decision_test.go`: refusal of a connect and of each kind of telegram (a refuse-all sweep over group, property, descriptor, connection-oriented and broadcast telegrams), the decision's input, a decision that fails (error, panic, `runtime.Goexit`) or answers after `Close` or after its connection ended refuses, a blocking decision holds only its own connection, routing, the secure-session events, `CloseConnection`, a reconnection reported as a disconnect and a connect; callbacks that panic or end their goroutine (`internal/guard`, client `TestOnTelegramGoexit`, tunnel `TestStateHandlerFailures`) | `make test` |

## Coverage

`make coverage-check` measures every library package with `-coverpkg`
(excluding examples, e2e, interop and the test helpers internal/fakeknx,
internal/leak and internal/capture) and fails below 90 %. The codec packages are expected to
stay at or above 90 %. At v0.11.1 (2026-11-15, macOS with multicast): total
96.3 %; root, knxnetip, cemi, apdu 100 %; dpt 99 %; device 99 %; tunnel
96 %; server 94 %; client 93 %; discovery 93 %; routing 92 %.

`make coverage-pkg-check` adds a floor of 85 % per package (`COVER_PKG_MIN`),
from the same profile; the Linux CI job runs it. `internal/mcast` is the
package closest to it: what is left there are failures of socket options that
loopback cannot provoke.

## Extended tier

`.github/workflows/extended.yml` runs every night: every fuzz target for five
minutes, on a runner per package with fuzz targets (`make fuzz-packages`
lists them; `make fuzz FUZZ_PKGS=./knxnetip` runs one), `make captures-extended` (every recorded TP1 frame against the
dataset authors' CSV exports, downloaded and checked against their SHA256),
the whole suite on a 32-bit architecture (`GOARCH=386 go test -count=1 ./...`,
without the race detector, which 386 does not have) and the whole suite five
times with the race detector and `KNX_REQUIRE_MULTICAST=1`. A failing fuzz
input is uploaded as an artifact; commit it to
`<package>/testdata/fuzz/<Target>/` with the fix. `interop.yml` runs weekly.

## Lifecycle contract matrix

The contract tests of otfabric/engineering `standards/lifecycle.md`, for the
types that hold a socket or a goroutine: `tunnel.Conn` (T), `routing.Conn`
(R), `client.Client` (C), `client.Device` (D) and `server.Server` (S).
`devmgmt.Conn` is a thin wrapper of T. The tests are in the package of the
type unless a package is named.

| Row | Scenario | Tests | Not applicable, or not covered |
|---|---|---|---|
| L1 | Close twice | T `TestCloseSendsDisconnect`; R `TestClose`; C `TestClose`; D `TestDeviceCloseConcurrently`; S `TestLifecycle` (never started), `TestCloseConcurrently` (started) | — |
| L2 | Two goroutines call Close | T, R, C, S `TestCloseConcurrently`; D `TestDeviceCloseConcurrently` | S: a second concurrent `Close` returns at once, before the first has finished (LIMITATIONS.md); the test waits for all of them |
| L3 | Close during a blocked read | T `TestCloseConcurrently`, `TestCloseDuringSend`, `TestReceiveDrainsAfterClose`; R `TestCloseConcurrently`, `TestClose`; C `TestCloseConcurrently`, `TestReadEndsWithClient`; D `TestDeviceRequestEndsWithClose` | S: n/a, no blocking read |
| L4 | Close during a write | T `TestSendTurnEndsWithContextAndClose`, `TestCloseDuringSend`, `TestTCPWriteBounded`, `TestSecureCloseServerNotReading`; R `TestSendTurnEndsWithContextAndClose`, `TestRoutingBusy`; S `TestCloseDisconnectsClients`, `TestRoutingBusyPausesServer` | C, D: n/a, they write through the link |
| L5 | Close during the handshake | T: `Dial` gives no handle before it is connected, its context ends it: `TestDialContextCanceled`, `TestSecureDialContextEnds`; R: `TestSecureListenContextEnds`; S `TestLifecycle` (Start after Close), `TestStartCloseRaceSecureRouting` | C, D: n/a, no handshake |
| L6 | Cancel a pending request | T `TestSendContextEndsBeforeAck`, `TestContextCancel`; R `TestSendTurnPassedOn`; C `TestGroupReadCancelLeavesNothing`; D `TestDeviceRequestAfterCancel`, `TestDeviceCancelIsNotTimeout` | S: n/a, no requests of its own |
| L7 | Response after the request ended | T `TestLateAndDuplicateAcks`, `TestSendConfirmMissing`, `TestSendContextEndsBeforeAck`; C `TestGroupReadCancelLeavesNothing`; D `TestDeviceRequestAfterCancel`; devmgmt `TestLateConfirmationDiscarded` (a confirmation that arrived before the next request is discarded) | devmgmt: a confirmation that arrives after the next request of the same property was sent is taken for its answer (cEMI carries no correlation; LIMITATIONS.md) |
| L8 | Response after a reconnection | T `TestAckOfEarlierConnection`, `TestUnacknowledgedRequestOfEarlierConnection`, `TestReconnect`; e2e `TestReconnectAfterServerRestart`, `TestHostileReconnectSameEndpoint`, `TestChaosBlackhole` | R, C, D, S: n/a, no reconnection. T: an acknowledgement of the earlier connection that arrives after the first request of the new one was written, with the same channel and sequence number, cannot be told apart on the wire |
| L9 | A callback calls a public method | C `TestCallbackCallsClient`; S `TestTapCallsServer` | T: n/a, `WithStateHandler` forbids calling the Conn. R, D: n/a, no callbacks |
| L10 | A callback calls Close | C `TestCallbackClosesClient`, `TestCloseFromOnTelegram`; S `TestTapClosesServer` (from another goroutine: `Close` returns after the callback), `TestCloseFromTap`, `TestCloseFromEventHook`; T `TestCloseFromStateHandler` | a callback that starts a goroutine to call `Close` and waits for it makes `Close` wait one second (`report.StopWait`): C `TestCloseFromGoroutineOfOnTelegram` |
| L11 | Slow callback | C `TestOnTelegramOffTheReader`, `TestSubscribe` (a full subscription drops and counts); S `TestJanitorRunsNoApplicationCode`, `TestClientNotAcking`, `TestConcurrentClients` (one sender per connection); T `TestRetransmitOffTheMetrics`, server `TestTunnelReaderRunsNoMetrics`; R `TestReaderRunsNoMetrics` | — |
| L12 | Queue at capacity | T `TestQueueFull`; R `TestReceiveErrorsAndQueue`, `TestLostMessageAndEventOverflow`; C `TestSubscribe`, `TestGroupReadAllMaxResponses`, `TestAnswersBounded`, `TestAnswersBoundedByOption`; S `TestQueueFull`, `TestChannelsExhausted`, `TestDeviceManagementLimit`, `TestTCPLimitPlain`; discovery `TestSearchMaxResults` | the 16 responses of a pending read and the 32 frames of a `Device` drop without a counter |
| L13 | Concurrent sessions | S `TestConcurrentClients`, `TestSecureTunnelSourceBound`, `TestSecureSessionUDPSpoofedRequests`; e2e `TestHostileSpoofedChannelFrames`, `TestHostileSequence` | T, R, C, D: n/a, one session |
| L14 | Failure during construction | T `TestDialFailureReleasesSocket`, `TestSecureDialContextEnds`, `TestDialErrors`, `TestDialRefused`, `TestDialTimeout`, `TestHandshakeErrors`; R `TestSecureListenContextEnds`, `TestListenErrors`; S `TestStartFailureReleasesSockets`, `TestOptionsAndStartErrors`, `TestStartAddressNotAvailable` | C, D: n/a, `New` and `Device` open nothing |
| L15 | Shutdown(ctx) | — | n/a: no type has a graceful shutdown; `Server.Serve(ctx)` closes when its context ends (`TestLifecycle`) |
| L16 | Close racing a reconnection | T `TestCloseWhileReconnecting`, `TestCloseReleasesChannelOfReconnection` | a CONNECT_RESPONSE more than 1 s after `Close` began finds the socket closed: the server keeps that channel until its heartbeat timeout |

## Callback isolation matrix (C1–C12)

The rows of otfabric/engineering `standards/concurrency.md`. Where each
callback runs, its queue and what `Close` waits for:
[OBSERVABILITY.md](OBSERVABILITY.md#application-callbacks).

| Row | Scenario | Tests | Not applicable, or not covered |
|---|---|---|---|
| C1 | A callback blocks | server `TestJanitorRunsNoApplicationCode` (a tap blocked on a repetition of the server's device does not hold heartbeat expiry), `TestTunnelReaderRunsNoMetrics`, `server/telegramlane_test.go` and `server/connectdecision_test.go` (a blocked decision holds only its connection or sender); client `TestOnTelegramOffTheReader`; tunnel `TestRetransmitOffTheMetrics`; routing `TestReaderRunsNoMetrics`; mgmt `TestResponderTwoPeers` (one requester's `Properties` call does not hold another requester or `Repeat`) | — |
| C2 | A callback re-enters its API | client `TestCallbackCallsClient`; server `TestTapCallsServer` | — |
| C3 | A callback calls another API of the library | — | not covered: no lock of the library is held while a callback runs, so there is no lock order to invert |
| C4 | A callback calls Close | client `TestCloseFromOnTelegram`; server `TestCloseFromTap`, `TestCloseFromEventHook`; tunnel `TestCloseFromStateHandler` (each returns well within `report.StopWait`); server `TestCloseFromAnotherServersTap` (from another instance's callback: prompt, the calls in progress counted as abandoned, nothing called after `Close`); client `TestCloseFromGoroutineOfOnTelegram`, server `TestCloseFromGoroutineOfTap`, tunnel `TestCloseFromGoroutineOfStateHandler` (indirect, not recognised: bounded by `report.StopWait` and counted); `internal/guard` `TestOnCallbackGoroutine`, `TestCallbackNotInlined` | — |
| C5 | Every reservation taken | server `TestConnectDecisionBudget`, `TestConnectDecisionShareOfOneSource`, `TestLaneBudget`, `TestTelegramShareRefusesNoOrdinaryTraffic` | — |
| C6 | Repeated timeouts | server `TestConnectDecisionBudget`, `TestLaneBudget` (the budgets are released when a decision ends); client `TestAnswersBounded` | no test over generations under `testing/synctest` |
| C7 | A result after its deadline, its session's end or Close | server `TestConnectDecisionDeadline`, `TestTelegramDecisionDeadline`, `TestConnectAuthorizerLateAfterClose`, `TestTelegramAuthorizerLateAfterClose`, `TestTelegramAuthorizerLateAfterConnectionEnd`; mgmt `TestResponderAnswerAfterDisconnect` | — |
| C8 | An observer blocks or fails | server `TestEventsQueueApartFromLogEntries`, `server/report_internal_test.go`, `server/observers_test.go`; `internal/guard` `TestDelivery` (bounded queue, drops counted, the gap announced, order kept); `internal/report` `TestReporterDrops` | — |
| C9 | A store commits and fails | — | n/a: no store callback; the Data Secure replay state is read from the table by the application (LIMITATIONS.md) |
| C10 | Panic or Goexit in a callback | server `TestMetricsGoexitOnTheReadLoop`, `TestLoggerGoexitOnTheJanitor`, `TestCallbacksThatEndTheirGoroutine`, `TestTunnelReaderSurvivesGoexit`; client `TestOnTelegramGoexit`; tunnel `TestStateHandlerFailures`; routing `TestReaderSurvivesGoexit`; `internal/guard` `TestRunGoexit`; `internal/report` `TestReporterGoexit` | — |
| C11 | Close while a callback is abandoned | server `TestCloseWaitsForTap`, `TestCloseAbandonsTelegramAuthorizer`, `TestCloseAbandonsConnectAuthorizer`; client `TestCloseAbandonsOnTelegram`, `TestCloseAbandonsLinkReceive`, `TestCloseAbandonsLinkSend`; tunnel `TestCloseAbandonsStateHandler`, `TestCloseAbandonsLogger`; routing `TestCloseAbandonsMetrics`; secure `TestRoutingTimerStopAbandonsNotify`; `internal/guard` `TestRunUntil`, `TestDeliveryStopAbandons`; `internal/report` `TestReporterStopAbandons` | — |
| C12 | Nothing configured | server `TestRequestAllocationBudgetUnset` | — |

The tests of construction failures and of `Close` count the open file
descriptors of the process before and after, next to the goroutine check of
`internal/leak`.

## Determinism

The lifecycle tests and the tests of timers wait for events, not for time
to pass: a frame the fake peer received, a metrics callback, a value on a
channel, a context that reports when a call starts to wait on it. A bound
of 2 s only ends a wait that would otherwise hang, and its failure message
names what did not happen. Where time itself is the subject and no socket
is involved, the clock is that of `testing/synctest`: the routing timer of
package `secure`, the pauses of `internal/backoff`, and the accept and read
loops of the server, of `routing.Conn` and of `internal/udp`, which take an
injected accept or read function.

Still waiting real time: tests of the rate and of ROUTING_BUSY pauses with
real sockets (lower bounds on elapsed time), the authentication and session
timeouts of the server (`server/limits_test.go`), `mgmt.Responder`, which
reads the wall clock, the chaos suite, and the polling helper `eventually`
of the older tests. Discovery `TestEndedContextReturnsPromptly` measures
how long `Search` and `Describe` take once their context ended, against
an upper bound (1 s) ten times shorter than their own timeout.

## Allocation budgets

A fuzz run does not show that a decoder allocates within bounds, so tests
measure it (`runtime.MemStats.TotalAlloc` per call): `knxnetip.ReadFrame`
with a total length of 1025, 32767, 32768 and 65535 octets (refused after
the header, within 1 KiB), `knxnetip.Parse` of the longest frame,
`knxnetip.ParseDIBs` of as many blocks as a frame holds, and
`keyring.Parse` one step over each of its limits (size, depth, elements)
and far over them. `server/alloc_internal_test.go` pins the allocations
of one tunnelled telegram with nothing configured (`testing.AllocsPerRun`):
8 on go1.27.4 darwin/arm64, so a metric, an observation or a decision
point that is not set adds nothing (v0.16.0 took 9). The limits and their tests are listed in
[SECURITY.md](SECURITY.md#resource-limits).

## Helpers

- `internal/fakeknx`: a scriptable fake KNXnet/IP peer over a loopback UDP
  socket, used to drive the client through failure paths (lost ACKs,
  refused connections, server-initiated disconnects).
- `internal/capture`: reads the recorded traffic of `testdata/captures`
  (pcap, pcapng, gzip, K12 text; TP1 frames and KNXnet/IP over UDP and
  reassembled TCP), counts what go-knx decodes and holds the manifest and
  the oracle comparisons.
- `internal/leak`: checks that no goroutine outlives the code under test by
  comparing goroutine stacks, so a failure names the goroutine. `leak.Check`
  covers one test; `leak.VerifyNoLeaks` in `TestMain` covers every test of
  the packages that start goroutines (client, discovery, routing, server,
  tunnel) and of the e2e suite.
- `internal/backoff` and `internal/guard` are library packages with their
  own tests: the pauses of retrying loops and the reconnect jitter, and the
  call of application callbacks.

## Benchmarks (Apple M1, loopback, Go 1.27.4, 2026-11-15)

| Benchmark | Result |
|---|---|
| `BenchmarkGroupWrite` (client): GroupWrite round trip (ACK + L_Data.con) | about 16 000 per second |
| `BenchmarkConcurrentClients` (server): 8 tunnelling clients writing concurrently, each telegram acknowledged, confirmed and delivered to 7 clients | about 7 000 telegrams per second |

Measured with
`go test -run '^$' -bench 'GroupWrite|ConcurrentClients' -benchtime=2s ./client ./server`
(16 400 to 16 700 writes per second and 7 000 to 7 500 telegrams per second
in three runs). These are measurements, not guarantees: a real TP line
carries about 50 telegrams per second.

## When CI runs

| Event | Workflow | What runs |
|---|---|---|
| Pull request | `pr.yml` | `docs.yml` (docsync, otfabric-policy) always; `ci.yml`, `interop.yml` unless every changed file is documentation; then `OT Fabric Required Checks` |
| Push to a branch | none | nothing; dispatch `ci.yml`, `interop.yml` to test a branch without a pull request |
| Push to `main` | `docs.yml` | the light checks; the merged commit was tested as the pull request's merge commit |
| Schedule | `extended.yml`, `interop.yml` | the scheduled runs, on `main` |
| Release | `release.yml` | the release workflow tests the release commit again |

Documentation means an added or modified `*.md` file outside `.github/`, `testdata/` and `vendor/`, other than `AGENTS.md` and `CLAUDE.md`. A deleted or renamed document, or any other file, runs everything. `OT Fabric Required Checks` fails unless every job that applies succeeded; its summary lists them.
