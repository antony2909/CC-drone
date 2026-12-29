# Wire protocol v1 (contract)

All integers big-endian. Datagram length is always 48.

## Data packet
| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version (high 4 bits), type (low 4 bits) |
| 1 | 1 | flags (handshake: fragment index 0..1) |
| 2 | 2 | senderId |
| 4 | 2 | destId (ground station = 0) |
| 6 | 2 | epoch (session number) |
| 8 | 4 | seq |
| 12 | 4 | timeMs since session start |
| 16 | 16 | encrypted payload |
| 32 | 16 | Poly1305 tag |

Bytes 0..15 are cleartext and authenticated as AAD.
Nonce (12 bytes, not transmitted): epoch(2) | senderId(2) | seq(4) | 0x00000000.
seq never repeats under a key: rekey before wrap and after any restart.

## Types
1 HELLO, 2 HELLO_ACK, 3 TELEMETRY, 4 NAV_INTEGRITY, 5 COMMAND, 6 ACK, 7 HEARTBEAT, 8 ALERT

## Payloads (16 bytes, unused bytes are zero)
- TELEMETRY: lat i32 (1e-7 deg), lon i32, altM i16, vNorth i16 (cm/s), vEast i16, vDown i8 (dm/s), battery u8 (%)
- NAV_INTEGRITY: sats u8, hdop u8 (x10), cn0Mean u8 (dB-Hz), cn0StdDev u8 (x10), gpsClockOffsetMs i32, imuResidualDm u16, baroGpsDiffDm i16, fixType u8, reserved[3]
- COMMAND: cmdId u16, opcode u8 (1 HOLD, 2 GOTO, 3 RTL, 4 LAND), param u8, lat i32, lon i32, altM i16, ttlMs u16
- ACK: cmdId u16, result u8, reserved[13]
- HEARTBEAT: state u8, reserved[15]
- ALERT: code u8, score u8, evidence u16 (bitmask), reserved[12]

## Handshake: Noise_KK_25519_ChaChaPoly_SHA256
The Noise Protocol Framework specification is authoritative for the key schedule, hashing and handshake nonces.
Drone = initiator, station = responder. Static X25519 public keys are provisioned in advance.

    -> s
    <- s
    ...
    -> e, es, ss     HELLO
    <- e, ee, se     HELLO_ACK

Each message is 48 bytes: ephemeral public key (32) | tag of an empty payload (16).
It is sent as 2 packets: header (16) + fragment (32), flags = fragment index 0..1.
Fragment 1 holds the 16 remaining bytes and 16 zero bytes (reject non-zero padding).
In handshake headers seq = 0 and timeMs = 0.

- Prologue (same for both messages): "ccdrone-v1" | version u8 | drone id u16 | station id u16 | epoch u16.
- Unknown senderId: drop.
- HELLO is accepted only if epoch is greater than the last confirmed epoch (persisted on both sides).
- A pending session is replaced only by a higher epoch. A repeat of the same HELLO gets the same HELLO_ACK again.
- A drone retry resends identical HELLO bytes, or starts a new handshake with a higher epoch.
- After HELLO_ACK the drone sends a HEARTBEAT at once. The station keeps the old session, and sends nothing on the new one, until a valid data packet arrives on it.
- Reassembly: at most one pending handshake per senderId, 2 s timeout.
- Transport keys come from Noise Split(): first = drone to station, second = station to drone.
- Data packets use the format and nonce above, not the Noise transport message format.

## Replay and retries
- 64-packet sliding window per session and direction, updated only after the tag verifies.
- A command retry is a new packet (new seq) with the same cmdId. The drone executes a cmdId once and ACKs every copy.
- Commands are unicast per drone. No shared group key, so one captured drone cannot forge commands to others.
