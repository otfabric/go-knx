# KNX protocol introduction

For readers who do not know KNX yet. It explains the words and the shape of
the protocol that the other documents of `go-knx` assume. It does not replace
the KNX standard.

## What it is

KNX is a bus for buildings: light switches, blinds, heating, ventilation and
meters of many vendors work together on it. The KNX Association maintains it,
and it is standardised as ISO/IEC 14543-3. It succeeded the European
Installation Bus (EIB), a name still found in old documents.

Most devices hang on a two-wire cable (**KNX TP**) that also powers them. An
IP network joins through **KNXnet/IP**, spoken by a small gateway on the bus.

`go-knx` speaks KNXnet/IP, both as a client and as a gateway with virtual
devices; [LIMITATIONS.md](LIMITATIONS.md) lists what it does not do.

## Roles and data model

There is no central controller. A push button does not know the lamps it
switches. It sends a value to a **group address**, and every device that
belongs to that group acts on it.

| Address | Form | Meaning |
|---|---|---|
| Individual address | `1.1.5` | one device: area, line, device |
| Group address | `1/2/3` | one function, such as "ceiling light, office": main, middle and sub group |

In a device, a **group object** is an input or an output tied to one or more
group addresses. The program **ETS** of the KNX Association sets this up, and
its project is the only place where the meaning of the group addresses is
written down.

The bus does not say what type a value has. The two sides must agree on a
**datapoint type** (DPT): 1.001 is on or off, 5.001 a percentage, 9.001 a
temperature in two octets. Read with the wrong type, a value is nonsense and
not an error.

## On the wire

```text
UDP port 3671 (multicast 224.0.23.12 for routing and search)
  └─ KNXnet/IP     header, service type
       └─ cEMI          one bus message: source, destination, priority
            └─ APDU          group read, response or write, and the value
```

| Layer | Role | Package |
|---|---|---|
| KNXnet/IP | frames, search | `knxnetip`, `discovery` |
| Way to the bus | a tunnel to one gateway, or multicast routing | `tunnel`, `routing` |
| Bus message | cEMI and application data | `cemi`, `apdu` |
| Values | datapoint types | `dpt` |
| Use | group communication, a gateway | `client`, `server` |

- **Tunnelling** is a connection to one gateway, which allows only a few at
  the same time.
- **Routing** sends bus messages as multicast to all KNX/IP routers, without
  a connection or an acknowledgement.

## A typical exchange

```mermaid
sequenceDiagram
    participant C as Client
    participant G as KNX/IP gateway
    participant B as Bus devices
    C->>G: connect request (tunnelling)
    G-->>C: channel, and an individual address to use
    C->>G: group write 1/2/3 = on
    G-->>C: acknowledged
    G->>B: group write 1/2/3 = on
    G-->>C: confirmation: sent on the bus
    B-->>G: group write 1/2/4 = on (the actuator's status)
    G-->>C: group write 1/2/4 = on
```

- The confirmation says that the message was sent on the bus, not that a lamp
  is on. A well-planned project has a second group address for the status.
- To ask for a value, a client sends a group **read**; a device that has the
  read flag set answers with a group **response**.

## Terms

| Term | Meaning |
|---|---|
| Telegram | one message on the bus |
| Group address | the address of a function, shared by all devices that take part |
| Group object | an input or output of a device; also "communication object" |
| DPT | datapoint type: how a value is encoded, and its unit |
| Line, area | the parts of a large installation, joined by couplers |
| cEMI | the format of a bus message outside the bus |
| Tunnelling, routing | the two ways to reach the bus over IP |
| ETS | the engineering tool that configures devices |
| Keyring | a file exported from ETS with the keys of a secure project |

## Security

Classic KNX has none: whoever is on the cable, or reaches the gateway, can
send any telegram. There are two extensions. **KNX IP Secure** protects the
IP side, tunnelling with passwords and routing with a shared key. **KNX Data
Secure** protects single telegrams from device to device, also on the cable.
Do not make port 3671 reachable from the internet. [SECURITY.md](SECURITY.md)
has the settings of this library.

## What to read next

- [README.md](README.md): install and quick start
- [LIMITATIONS.md](LIMITATIONS.md): what is not implemented
- [docs/IMPLEMENTATION-STATUS.md](docs/IMPLEMENTATION-STATUS.md): features and evidence
- the KNX specifications, from the [KNX Association](https://www.knx.org/)
