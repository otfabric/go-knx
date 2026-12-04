# Limitations

What go-knx does not do, or does with restrictions. Feature status:
[docs/IMPLEMENTATION-STATUS.md](docs/IMPLEMENTATION-STATUS.md). Evidence:
[INTEROPERABILITY.md](INTEROPERABILITY.md).

## Certification and conformance

- **Nothing here is certified**: go-knx is not KNX certified and claims no
  conformance to the KNX standard
  ([docs/standards/CONFORMANCE.md](docs/standards/CONFORMANCE.md)).
- KNX IP Secure and KNX Data Secure are implemented from public sources and
  verified against xknx and Calimero; conformance to AN158/AN159 is not
  established.
- Passing the interop suites shows that go-knx and those stacks agree with
  each other, not that any of them conforms.
- No physical KNX IP interface or router has been tested live. Recorded
  traffic of physical devices is replayed instead
  ([testdata/captures](testdata/captures/README.md), class B): the KNXnet/IP
  sessions of an ABB IP-Router IPR/S and an ABB IPS/S2.1 with a test client
  (firmware unknown), and a KNX TP1 house installation whose device models
  are not documented.

## Not implemented

- KNX TP and RF media (TP1 frames are handled for busmonitor only), ETS
  project import, KNX IoT.
- Device-to-device link keys and secure commissioning (FDSK).
- Remote device management: no memory, restart or ADC services
  (`mgmt.Responder` acknowledges A_Memory_Read and A_ADC_Read in a
  connection and does not answer them; the recorded devices do).
- cEMI transport layer messages (T_Data_Connected, T_Data_Individual:
  message codes 0x41, 0x89, 0x4A, 0x94), which ABB IP devices use for local
  management, are kept as `cemi.Unknown`; Data Secure inside them is not
  decoded.
- Remote diagnosis and configuration (KNXnet/IP 0x0740-0x0744) is kept as
  `knxnetip.Unknown`.

## Restrictions

- **Tool access as a tool** is verified against go-knx's own device only: no
  third-party device with tool access was available.
- **Secure device management** uses user 1 (the management user) only.
- **Virtual devices** are application layer only.
- **Server properties**: the friendly name is writable; the other properties
  of the device management connection are read only.
- **Routing flow control** is honoured, not generated: go-knx never sends
  ROUTING_BUSY (the server drops routing indications its queue cannot hold
  and counts them), ROUTING_BUSY is applied whatever device its control
  field names, and ROUTING_LOST_MESSAGE is only reported. Checked against
  cB-Sigma knx-sim's router (knx-interop sim suite): go-knx's routing
  client waits the wait time after a ROUTING_BUSY and keeps going after a
  ROUTING_LOST_MESSAGE; the server's routing has no such third-party test.
- **Standard frames** carry an NPDU of at most 15 octets, enforced on encode
  and decode (Wireshark's synthetic cEMI captures hold standard frames up to
  248 octets, which go-knx refuses).
- **Link-layer repetitions**: `mgmt.Responder` has no TP1 data link layer.
  It acknowledges each repetition of a T_Data_Connected again (repeat flag,
  same sequence number), where the recorded TP1 devices answered once.
- **The server's M_Reset.req** does nothing: the virtual server has nothing
  to restart (a recorded ABB router restarts and ends its connections).
- **Many tunnelling addresses**: a description block has a one-octet
  length, so TUNNELLING_INFO lists the first 62 tunnelling slots and
  KNX_ADDRESSES the first 126 addresses. Each requested DIB type of an
  extended search is answered once.
- **Secure routing** remembers at most 4096 frames within the latency
  tolerance to refuse repeats; beyond that new frames are dropped until
  older ones expire. `routing.Listen` with `WithSecure` takes the whole
  synchronisation window (about 3.3 s at the default latency): give it a
  context that lasts longer, or it returns the context's error. A router
  that hears no time keeper in that window starts its own timer at the
  time since the process started ([SECURITY.md](SECURITY.md)).
- **A late devmgmt confirmation**: cEMI device management carries no
  correlation. `PropRead` and `PropWrite` discard the confirmations queued
  before they send their request, so a confirmation that arrived after
  its request timed out is not taken by the next request; one that
  arrives after the next request of the same property was sent is still
  taken for its answer.
- **Callbacks and Close**: `Close` of a client or server waits for the
  goroutine that runs a callback, so a callback calls it from another
  goroutine. A concurrent second `server.Server.Close` returns at once,
  before the first has finished.
- **Dialers**: `tunnel.WithDialer` supplies the TCP connection of a
  tunnel (and with it of `devmgmt.Dial` and `client.DialTunnel`). A UDP
  tunnel opens its own unconnected socket; an application cannot supply
  it. `WithDialer` does not combine with `WithLocalAddr`.
- **Key types print redacted**: the key types show `(redacted)` with the
  verbs of `fmt`, `%d` included, in `encoding/json` and in `log/slog`;
  `secure.Credentials` and the keyring entries, and a `keyring.Keyring`
  through them, show their keys and passwords redacted with the same
  verbs, in `encoding/json` and in `log/slog`; a `*datasecure.Table`, a
  `*secure.Session` and a `*secure.RoutingTimer` print a summary, `%#v`
  and `%d` too. JSON written this way does not read back into a key or a
  password. Not covered: `%p` of a key and `%w` outside `fmt.Errorf` (fmt
  calls no method of the value for them; `go vet` reports both);
  `encoding/xml` and `encoding/gob` write the octets of a key and the
  passwords.
- **A request whose caller left** before its TUNNELLING_ACK is not
  repeated: when the acknowledgement does not come within the request
  timeout, the next `Send` reports the connection as lost.
- **Keyrings** are read up to 4 MiB, 64 levels deep and 262144 elements.
- **Data Secure replay state** lives in the table: an application that
  does not persist `Table.Senders`, `Table.ToolSequences` and
  `Table.Sequence` accepts recorded telegrams again after a restart.
- **Description blocks**: an optional block of a known type that does not
  have its type's layout is kept as `knxnetip.UnknownDIB` when the
  DEVICE_INFO block decodes (as an ABB IP-Router IPR/S sends them).

## Decision points

The server's decision points (`server.WithConnectAuthorizer`,
`server.WithTelegramAuthorizer`) and what they cover are in
[SECURITY.md](SECURITY.md#decision-points). These classes of operation
have none:

- **TCP connections before a CONNECT_REQUEST.** A TCP connection is
  accepted while a slot is free (tunnelling addresses + 4); on it a
  client can search and describe, and on a secure server open a secure
  session. The connections it then opens are decided. There is no
  decision by address at accept, and the server opens its own sockets: an
  application cannot supply a listener, a socket or socket options.
- **Search and description** are answered to whoever asks, as the
  standard requires (an exemption, not a gap).
- **Requests inside a granted connection**: CONNECTIONSTATE_REQUEST,
  DISCONNECT_REQUEST, the tunnelling feature services (reading the
  interface's features, switching the feature info service), and on a
  device management connection the property reads, the friendly name
  write and M_Reset.req (which does nothing). The connection's decision
  covers them; there is no decision per request.
- **A decision does not see the server's assignment**: the connect
  decision runs before the channel and the tunnelling address are taken,
  so it gets the address the client asked for, not the one it will get.
  `EventConnected` reports both channel and identifier.
- **`mgmt.Responder` used on its own**: `Properties.ReadProperty` and
  `WriteProperty` decide each access with a bool and get neither the
  source address (claimed, on KNX) nor the service; there is no separate
  decision before them.
- **Client side.** A `client.Client` has no table of the operations the
  application may send (group addresses, services): an application that
  needs one restricts its own calls. A client with Data Secure sends a
  group telegram for a tool that authenticated with the client's tool key
  (group object diagnostics), to any group address the tool names; the
  tool key is the only check. `tunnel.Conn` and `routing.Conn` execute
  nothing their peer sends.
- **Facts not reported as events** (`server.Event`): the drops that
  `knx.Metrics.OnDropped` counts (sequence, duplicates, frames that fail
  authentication, plain frames on a secure server) and the frames that do
  not decode (`OnDecodeError`) carry an address, not a connection
  identifier. The server reports no stage after an answer was handed to
  the transport: not that it was written, nor that the peer received it.
- **runtime.Goexit in a `knx.Metrics` method or a `knx.Logger`** ends the
  goroutine of the library that called it: their methods run on that
  goroutine, without the goroutine of their own that the other callbacks
  get. A server calls them on its reporter, which it replaces when that
  happens. The client's reader, the tunnel's goroutines, a routing link
  and discovery do not replace theirs. A panic in either is recovered
  (for the logger, the entry is dropped).
- **A `knx.Metrics` or `knx.Logger` method that blocks holds the goroutine
  that calls it.** On a server that is the reporter, which holds the
  reports after it (and drops them past 1024, counted), not the clients;
  elsewhere the client's reader, a tunnel's or a routing link's
  goroutine.
- **A source is a network address.** The server's shares of its connect
  decisions and telegram lanes count by source (an IPv4 address, or an
  IPv6 /64). A UDP source can be forged: a peer that forges many sources
  is held by the budgets, not by a share. Behind NAT every client has the
  NAT's address and the clients share one source's share; put a limit
  per client in front of the server, or use TCP or KNX IP Secure, where
  more is needed.
- **A decision that blocks holds what it decides.** A `ConnectAuthorizer`
  over UDP holds its place among the 8 and its source's; a
  `TelegramAuthorizer` over UDP holds its lane (the telegrams of its
  connection or routing sender) and its place among the 16; over TCP
  either holds its connection. Its deadline refuses what it decides late,
  but the server cannot end the callback.

Decisions where public sources leave a choice (rounding ties, timer start,
NAT endpoints) are listed under "Deviations and decisions" in
[docs/IMPLEMENTATION-STATUS.md](docs/IMPLEMENTATION-STATUS.md).
