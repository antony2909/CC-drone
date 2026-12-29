# Phases

Each phase is done only when its acceptance checks pass. Review = run the `reviewer` agent.

## F0 Scaffold — skill: none, review: no
package.json, tsconfig (strict), folder layout, `npm run build`, `npm test` (node:test), .gitignore (keys/, dist/), git init.
Accept: build and an empty test pass.

## F1 Codec — skill: protocol-codec, review: yes
Encode/decode header and all payloads.
Accept: round-trip test per type, boundary values, wrong length/version/type rejected without throwing.

## F2 Security — skill: crypto, review: yes
X25519 key provisioning script, Noise KK handshake, session keys, AEAD seal/open, replay window.
Before starting: put a published Noise_KK_25519_ChaChaPoly_SHA256 vector (from the cacophony or snow projects) in test/vectors/. If it cannot be obtained, ask the user.
Accept: the published vector matches; tampering any byte of a data packet fails; replay rejected; wrong static key rejected; replayed HELLO does not replace the live session; lost HELLO_ACK recovers; lost fragment times out cleanly.

## F3 Network and simulator — skill: protocol-codec, review: no
UDP station and drone simulator, single thread, telemetry at 10 Hz, commands.
Accept: 1 station and 3 drones complete handshake, exchange telemetry and one command.

## F4 Workers — skill: workers, review: yes
Move crypto, sessions and per-drone state into workers sharded by senderId.
Accept: F3 tests still pass; benchmark for 100 drones at 10 Hz records p99 latency and drops in STATUS.md.

## F5 Fault tolerance — skill: fault-tolerance, review: yes
Heartbeat, command retry, link-loss failsafe, worker restart.
Accept: tests with 20% packet loss, a killed worker and a silent station.

## F6 Spoofing detection — skill: spoofing, review: yes
Per-drone checks in workers, swarm check in main thread, ALERT and response policy.
Accept: scenarios for jump, slow drift, clock jump and whole-swarm spoof are detected; a clean 10-minute simulated flight raises no alert.

## F7 Hardening — skill: verify-phase, review: yes
Fault injection (loss, reorder, duplication, garbage datagrams), rate limits on handshake, README.
Accept: all suites pass; 1M random datagrams cause no crash.

Later, only if requested: standby ground station, web dashboard.
