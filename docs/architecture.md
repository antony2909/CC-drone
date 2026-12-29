# CC-drone architecture

CC-drone is a Node.js/TypeScript simulation of a ground station communicating
with drones over UDP. It does not control hardware.

## System diagram

```mermaid
flowchart LR
    Entry["src/index.ts<br/>API exports and demo entry point"]
    Demo["Simulation<br/>3 local drones"]
    Drone["DroneLink<br/>heartbeat, commands, failsafe"]
    DroneSession["HandshakeCoordinator + DataSession<br/>drone-side session"]
    Socket["Station<br/>UDP socket and routing"]
    Control["Station control<br/>link state and command retries"]
    Worker["Worker shard<br/>handshake and per-drone session"]
    Epoch["Epoch storage<br/>provided by caller"]
    Protocol["Protocol codec<br/>48-byte packets"]

    Entry --> Demo
    Demo --> Drone
    Drone --> DroneSession
    DroneSession <-->|"UDP: handshake and encrypted packets"| Socket
    Socket --> Control
    Socket <-->|"batched messages<br/>senderId % worker count"| Worker
    Control -->|"commands and heartbeats"| Worker
    Worker -->|"persist request"| Control
    Control <-->|"load and persist epochs"| Epoch
    DroneSession <-->|"load and persist epochs"| Epoch
    DroneSession -.-> Protocol
    Worker -.-> Protocol
```

The demo generates new keys for each run, binds to `127.0.0.1`, and uses
temporary epoch files. It sends fixed telemetry, logs and acknowledges a HOLD
command, then closes its sockets and workers. Its command handler rejects other
commands; it is not a flight dynamics simulator.

## Components

| Component | Responsibility |
|---|---|
| [`src/index.ts`](../src/index.ts) | Exports the public APIs. Running it directly starts the demo; importing it does not. |
| [`src/simulator/demo.ts`](../src/simulator/demo.ts) | Sets up a station and three simulated drones, temporary identities, telemetry and cleanup. |
| [`src/c2/station.ts`](../src/c2/station.ts) | Owns the UDP socket, routes packets to shards, tracks links and retries commands until ACK or failure. |
| [`src/workers/worker.ts`](../src/workers/worker.ts) | Maintains responder handshakes and sessions for its assigned drones; processes batched datagrams, commands and heartbeats. |
| [`src/workers/messages.ts`](../src/workers/messages.ts) | Defines worker messages, shared timing defaults and link states. |
| [`src/crypto/handshake.ts`](../src/crypto/handshake.ts) | Implements handshake coordination and the drone-side `DroneLink`, including command deduplication and failsafe callbacks. |
| [`src/crypto/session.ts`](../src/crypto/session.ts) | Seals and opens data packets and maintains a replay window. |
| [`src/crypto/noise.ts`](../src/crypto/noise.ts), [`keys.ts`](../src/crypto/keys.ts) | Provide the Noise KK handshake and X25519 key helpers. |
| [`src/protocol/packet.ts`](../src/protocol/packet.ts), [`layout.ts`](../src/protocol/layout.ts) | Encode and decode packets using the shared wire layout. |

The station bounds its telemetry queue and drops the oldest queued telemetry
when full. It batches work per shard and transfers copied datagram buffers.

## Communication flow

```mermaid
sequenceDiagram
    participant D as Simulated drone
    participant S as Station
    participant W as Assigned worker
    D->>S: HELLO (2 UDP fragments)
    S->>W: Forward fragments in batches
    W-->>S: HELLO_ACK fragments
    S-->>D: HELLO_ACK (2 UDP fragments)
    Note over D,W: Drone confirms its epoch and creates a session
    D->>S: Authenticated HEARTBEAT
    S->>W: Forward heartbeat
    Note over S,W: Worker requests epoch persistence and confirms the session
    D->>S: Encrypted TELEMETRY
    S->>W: Forward telemetry
    W-->>S: Authenticated packet
    S->>W: COMMAND request
    W-->>S: Encrypted COMMAND
    S->>D: COMMAND
    D-->>S: Encrypted ACK
    S->>W: Forward ACK
    W-->>S: Authenticated ACK
    Note over S: Resolve the pending command
```

Each datagram is exactly **48 bytes**. Data packets contain a 16-byte
authenticated header, a 16-byte encrypted payload and a 16-byte authentication
tag. Handshake messages use two datagrams with the same 16-byte header and
32-byte fragment layout. See the [wire protocol](./protocol.md) for field
offsets, packet types and handshake details.

## Fault tolerance

- Both sides send heartbeats at 1 Hz. A link becomes `DEGRADED` after 3 seconds
  and `LOST` after 10 seconds without authenticated traffic.
- Commands are unicast and retried with exponential backoff from 200 ms, up to
  five total attempts or the command TTL. The drone remembers recent command
  IDs and acknowledges duplicates without executing them again.
- On link loss, `DroneLink` invokes a HOLD failsafe callback, followed by RTL
  after a configurable delay. If GPS is reported as spoofed, it invokes LAND
  instead of RTL. These are callbacks, not hardware controls.
- When a station worker exits, the station respawns its shard. Drones rekey
  after detecting station silence; session sequence numbers are not restored.
- Epoch persistence is supplied by the caller. The demo's temporary files and
  temporary keys are for the lifetime of that run, not persistent deployment.

The defaults are defined in [`LINK_CONFIG`](../src/workers/messages.ts). GPS
spoofing detection itself is planned for F6 and is not yet implemented; the
failsafe accepts a spoofing-status callback.

## Run and test

Requires Node.js 24.

```sh
npm start       # build and run the finite local demo
npm run build   # compile TypeScript into dist/
npm test        # run the test suite
```

See [phase status](./STATUS.md), [development phases](./phases.md), and the
[protocol contract](./protocol.md) for implementation status and details.
