# Status
Current phase: F5
Done: F0 scaffold (build and empty node:test pass); F1 codec (48-byte layout, payload round trips, malformed packet rejection); F2 security (published Cacophony vector, KK handshake, AEAD, replay window, fragment lifecycle); F3 network and simulator (UDP station and 3-drone integration); F4 workers (senderId shards, batched datagrams, bounded telemetry queues, restart epoch behavior); F5 fault tolerance (1 Hz heartbeats, ACK-based retries, link states, DroneLink failsafe and rekey, worker respawn; 41 tests pass incl. 20% loss, killed worker, silent station)

## Decisions
- 48-byte packet = 16 header + 16 payload + 16 tag; asymmetric crypto only in the handshake.
- Handshake: Noise KK with static X25519 keys (approved by the user). No signatures.
- Commands are unicast per drone, no group key (confirmed by the user).
- Simulation only, no hardware (confirmed by the user).

## Open issues
- Node 24.24.0 is installed via nvm; the nvm default is Node 26, so run `nvm use` (see .nvmrc). Non-interactive shells may need `source ~/.nvm/nvm.sh` first.
- F4 benchmark: 100 drones at 10 Hz; end-to-end p99 5.33 ms, 0 queue drops, 1000/1000 packets received.
- F5: `sendCommand` now resolves on the drone ACK; callers must not reuse a cmdId among a drone's last 256 commands.
- F5: rekey is drone-initiated after 3 s of station silence (no new packet type).
- F5: timing lives in `LINK_CONFIG` (`src/workers/messages.ts`), `DroneLink` in `src/crypto/handshake.ts`; `src/drone` is still empty.
