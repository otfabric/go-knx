# API

Every exported package, its main types, and how to construct, use and close them. Signatures and options are in the package documentation; a minimal program for each use is in the [README](README.md#quick-start).

## Conventions

- Blocking calls take a `context.Context`.
- Configuration is by functional options (`tunnel.Option`, `routing.Option`, `client.Option`, …).
- Logging and metrics are injected: [OBSERVABILITY.md](OBSERVABILITY.md). Errors: [ERRORS.md](ERRORS.md).
- Everything that holds a socket has a `Close` that the caller must call; the tables below name it.

## Group communication

| Package | Construct | Use | Close |
|---|---|---|---|
| `client` | `DialTunnel(ctx, addr, topts, opts...)`, `ListenRouting(ctx, ropts, opts...)`, or `New(link, opts...)` over a `client.Link` | `GroupWrite`, `GroupRead`, `GroupReadAll`, `GroupRespond`, `Subscribe` (returns a `*Subscription` with channel `C()`); `Done`, `Err` report the end of the link | `Client.Close` |
| `client` | `Client.Device(addr, opts...)` returns a `*client.Device` | access to one device through the client: `PropertyRead`, `PropertyWrite`, `PropertyElements`, `PropertyDescription` (returns a `mgmt.Description`), `DescriptorRead`; the `Connected()` option uses a transport-layer connection | `Device.Close` |
| `tunnel` | `Dial(ctx, addr, opts...)` returns a `*Conn`, UDP or TCP (`WithDialer` supplies the TCP connection) | tunnelling, busmonitor and feature services | `Conn.Close` |
| `routing` | `Listen(ctx, opts...)` returns a `*Conn` | routing indications on the multicast group | `Conn.Close` |
| `device` | `New(name, addr)`; `NewGroupObject(name, id, flags, addresses...)` | a virtual device: `Add`, `OnChange`, and `Handle`, `Transmit` on `cemi.LData` frames | nothing to close: it holds no socket |

## Server

| Package | Construct | Use | Close |
|---|---|---|---|
| `server` | `New(opts...)` returns a `*Server` | `Start(ctx)` or `Serve(ctx)`; answers discovery and description, accepts tunnels; `Connections` (each with its `ID` and `Kind`), `CloseConnection(id)` ends one | `Server.Close` |
| `mgmt` | a `Responder` struct literal | device side of remote device management: `Handle(frame)` returns the answers; the application implements `Properties` and `Describer` | nothing to close |

### Decision points and events of the server

| Option | Signature | Asked for | Refusal |
|---|---|---|---|
| `WithConnectAuthorizer(a)` | `ConnectAuthorizer func(ctx context.Context, req ConnectRequest) error` | every CONNECT_REQUEST, after the server's own checks, before a channel is taken | CONNECT_RESPONSE with the status of a `*knxnetip.StatusError` in the error, else E_AUTHORISATION_ERROR |
| `WithTelegramAuthorizer(a)` | `TelegramAuthorizer func(ctx context.Context, req TelegramRequest) error` | every L_Data.req of a tunnel and every routing indication, before the virtual network | negative L_Data.con; a routing indication is discarded |
| `WithEvents(f)` | `func(Event)` | the security-relevant facts: `EventConnected`, `EventConnectRefused`, `EventDisconnected` (with a `Reason`), `EventAuthenticated`, `EventAuthenticationFailed`, `EventSessionRefused`, `EventSessionEnded`, `EventTCPRefused`, `EventTelegramAllowed`, `EventTelegramRefused` | — |

nil allows. A decision that panics, calls `runtime.Goexit`
(`ErrDecisionFailed`) or allows after the server closed or its connection
ended (`ErrDecisionEnded`) refuses. Neither runs on the server's UDP read
loop. The connect decision runs, over UDP, on a goroutine of its own (at
most 8 at a time and 1 per source, a further request refused with
E_NO_MORE_CONNECTIONS), with a deadline of CONNECT_REQUEST_TIMEOUT
(10 s), after which it refuses without an answer; over TCP on the
connection's goroutine. The telegram decision runs, over UDP, on the lane
of its tunnelling connection or routing sender, which takes their
telegrams in order (4 wait besides the one decided; 16 lanes of each
kind, 2 per source), with a deadline of 3 s; over TCP on the
connection's goroutine. The logger and the metrics run on the server's
reporter, the event hook on a goroutine of its own with a queue of its
own, each in order.
Where each runs, what it holds, its context and what it grants:
[SECURITY.md](SECURITY.md#decision-points); the events:
[OBSERVABILITY.md](OBSERVABILITY.md#events).

## Discovery and management

| Package | Construct | Use | Close |
|---|---|---|---|
| `discovery` | package functions `Search(ctx, opts...)`, `Describe(ctx, addr, opts...)` | finds KNXnet/IP servers; returns `[]Result` and `knxnetip.DIBs` | nothing to close |
| `devmgmt` | `Dial(ctx, addr, opts...)` returns a `*Conn` (uses `tunnel` options) | reads and writes interface object properties; `*PropertyError` | `Conn.Close` |
| `mgmt` | `ParseProperty(tpdu)`, `ParseDescription(tpdu)`, `DescriptionReadTPDU(tpci, object, pid, index)`, `DescriptorTPDU(tpci)` | services of remote device management; `Description` (encodes with `Data`, `TPDU`), `PDT` (property datatype: `Size`, `String`) | no connection of its own |

## Bounds

Calls that wait for a peer, or collect its answers, are bounded even when the caller gives no deadline or limit:

| Call | Bound | Option |
|---|---|---|
| `client.GroupRead` | `DefaultReadTimeout` (3 s) without a context deadline | the context |
| `client.GroupReadAll` | `DefaultMaxResponses` (1000) responses, then it returns | `WithMaxResponses(n)` |
| `discovery.Search` | `DefaultMaxResults` (256) servers, then it returns | `WithMaxResults(n)` |
| `devmgmt` `PropRead`, `PropWrite` | `DefaultTimeout` (3 s) without a context deadline, then `knx.ErrTimeout` | the context |
| `client.Device.PropertyWrite` | `MaxPropertyData` (250) octets, refused before sending | none |
| `tunnel.Conn.Send` over TCP | each write bounded by the request timeout; a write the server does not take ends the connection (`knx.ErrConnectionLost`) | `tunnel.WithRequestTimeout` |
| `server` secure sessions | a session or TCP connection that does not authenticate within `DefaultSecureAuthTimeout` (10 s) ends | `server.WithSecureAuthTimeout` |
| `keyring` `Load`, `LoadFile`, `Parse` | 4 MiB, nesting depth 64, 262144 elements | none |
| `tunnel.Conn.Send` | a frame too long for one KNXnet/IP datagram (once secured, too) returns `knx.ErrInvalidValue`; the connection stays up | none |
| `tunnel.Conn.Send`, `FeatureGet`, `FeatureSet`, `routing.Conn.Send` | one at a time; a call that waits for its turn returns when its context ends or the `Conn` closes | the context |
| `tunnel.Dial` with `WithSecure` | the KNX IP Secure handshake ends with the connect timeout or the context, whichever is first | `tunnel.WithConnectTimeout`, the context |
| `routing.Listen` with `WithSecure` | returns after the whole timer synchronisation window (about 3.3 s at the default latency); a context that ends inside it gives the context's error and no `Conn` | the latency of `routing.WithSecure` |
| `tunnel.WithReconnect` | each attempt waits a random time between half the backoff and the backoff (1 s doubling to 30 s by default) | `tunnel.WithReconnect(min, max)` |
| `client` with `WithDataSecure` | at most `DefaultMaxPendingAnswers` (16) answers to individually addressed requests wait for the link; further ones are dropped | `client.WithMaxPendingAnswers(n)`, 1 to 65536 |
| `routing.Conn.Send`, the server's routing sender | the pause after a ROUTING_BUSY is the frame's wait time (up to 65.535 s) plus a random extension | `routing.WithMaxBusyPause(d)`, `server.WithRoutingMaxBusyPause(d)`: a ceiling, none by default |
| `routing.Conn.Send`, the server's routing sender | the busy counter N grows by one per ROUTING_BUSY more than 10 ms after the previous one; it sets the random extension (up to N × 50 ms), the reduced rate after the pause (a gap N + 1 times the normal one) and how long it lasts (N × 100 ms) | `routing.WithMaxBusyCount(n)`, `server.WithRoutingMaxBusyCount(n)`: a ceiling, none by default |

Every limit, with its test, is in [SECURITY.md](SECURITY.md#resource-limits).

A cancelled context ends a call with an error matching `context.Canceled`. An expired deadline ends a `tunnel.Dial`, `tunnel.Conn.Send`, `Receive`, `FeatureGet`, `FeatureSet`, `routing.Listen`, `routing.Conn.Send`, `Receive`, `discovery.Search`, `Describe`, `client.GroupRead`, `client.Device` or `devmgmt` call, and with them `client.DialTunnel`, `client.ListenRouting`, `GroupWrite` and `GroupRespond`, with an error matching `knx.ErrTimeout` and `context.DeadlineExceeded`. Compare these errors with `errors.Is`, not `==`: they wrap the sentinels.

After `Close` the calls of a type return an error matching `knx.ErrClosed`, and a call that waits when `Close` comes ends with it; this holds for the requests of a `client.Device` after its own `Close` and after the client's ([ERRORS.md](ERRORS.md)).

## Ownership

Each subscription, `OnTelegram` callback and read of a `client.Client` gets its own copy of a delivered `Telegram` (its `Frame` and `Value.Data`), and each `server.Server.Subscribe` callback its own copy of the frame: a consumer may change or keep it. `cemi.NewGroupFrame` and `NewIndividualFrame` copy the TPDU they are given.

## Callbacks

No reader, timer or sender of the library runs the application's code or waits for it. `client.Client.OnTelegram`, `tunnel.WithStateHandler` and `server.WithEvents` run on a goroutine of their type's own behind a bounded queue that drops and counts (`Stats()`, and `Telegram.LostBefore`, `Event.LostBefore` announce a gap); `knx.Logger` and `knx.Metrics` on the type's reporter; `server.Server.Subscribe` and `device.Device.OnChange` on the goroutine that distributes the telegram, never the read loop or the janitor. A callback may call its type's methods, `Close` included. `Close` waits for the callbacks in progress or queued before it at most one second (`report.StopWait`), then abandons them; `Stats().Abandoned` counts them until they return, `Stats().AbandonedTotal` for good. Called on a goroutine the library runs application code on, `Close` does not wait for the callbacks of that kind in progress: it abandons them at once, counted, and returns promptly. A callback that does not return normally is stopped there and logged at error level with its stack ([OBSERVABILITY.md](OBSERVABILITY.md#application-callbacks)). `mgmt.Responder` calls its `Properties` with no lock held: one slow access holds up only its own request.

## Security

| Package | Construct | Use |
|---|---|---|
| `keyring` | `LoadFile(path, password)`, `Load(r, password)`, `Parse(b, password)` | reads `.knxkeys` files into a `*Keyring` |
| `secure` | `NewCredentials`, `NewKeyPair`, `NewSession`, `NewRoutingTimer` | KNX IP Secure: key derivation and the session handshake |
| `datasecure` | `NewTable(keys, senders, seq)`, `Open`, `OpenSyncRequest`, `OpenSyncResponse` | KNX Data Secure for group communication; persist `Table.Senders`, `Table.ToolSequences` and `Table.Sequence` and restore them (`NewTable`, `Table.SetToolSequence`) to keep replay protection across restarts |

These hold no sockets and have nothing to close. The key types (`secure.Key`, `datasecure.Key`, `keyring.Key`) print `(redacted)` with the verbs of `fmt` (`Format`, `%d` too), marshal to the JSON string `"(redacted)"` (`MarshalJSON`) and log so (`LogValue`); `secure.Credentials` and `keyring.Backbone`, `Interface` and `Device` print and log with their keys and passwords redacted, with the verbs of `fmt` too (`String`, `GoString`, `Format`, `LogValue`), and `encoding/json` writes their keys and passwords as `"(redacted)"` (`Interface` and `Device`: `MarshalJSON`, the other fields as before; an empty password stays `""`); `keyring.Keyring` logs a summary and marshals through them; `*datasecure.Table`, `*secure.Session` and `*secure.RoutingTimer` print a summary without keys (`String`, `Format`). Use `k[:]` for the octets of a key, `[16]byte(k)` to marshal them as a JSON array ([LIMITATIONS.md](LIMITATIONS.md) has what the redaction does not cover).

A client without its own Data Secure table makes one for a tool key: `client.Client.DeviceWithToolKey(addr, key)` returns the error when that table cannot be made (`datasecure.NewTable` refuses a system clock before 2018-01-05); a `Device` made with `client.WithToolKey` returns that error from every request instead.

## Codecs

Pure encode and decode, with no I/O and nothing to close.

| Package | Main contents |
|---|---|
| `knx` (root) | `IndividualAddress`, `GroupAddress` and their `Parse…`, `MustParse…` functions, `Priority`, `State`, `Logger`, `Metrics`, sentinel errors |
| `knxnetip` | KNXnet/IP frames: header, HPAI, DIBs, core, tunnelling, routing and secure bodies |
| `cemi` | cEMI frames, `LData` |
| `apdu` | TPCI and APCI, `TPDU` |
| `dpt` | Datapoint types: `Get(id)` returns a `*Type`, which encodes and decodes application values; composite values are `Control`, `Step`, `TimeOfDay`, `Date`, `DateTime`, `SceneControl`, `Enum`, `RGB`, `RGBW`, `XYY`, `AccessData` (DPT 15), `OnOffInfo` (27), `Version` (217), `RoomSetpoints` (222, 275), `StatusMode` (6.020), `DoubleNibble` (25), `ModeNext` (206), `AlarmInfo` (219), `ScalingSpeed` (225), `MeteringValue` (229), `MBusAddress` (230), `HSV` (232.601), `TariffEnergy` (235), `PriorityControl` (236), `DALIGearDiagnostic` (237), `DALIDiagnostic` (238), `CombinedPosition` (240), `ConverterStatus` (244), `ConverterTestResult` (245), `ColourTransition` (249), `ColourTemperatureControl` (250), `GeoLocation` (255), `LightingActuatorStatus` (207.600), `BlindsStatus` (241), `BatteryInfo` (246), `RelativeRGBW` (252) and `RelativeRGB` (254) |
