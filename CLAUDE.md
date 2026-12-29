# Drone swarm C2 (simulation only, no hardware)

Ground station + N simulated drones over UDP. Defensive scope: command, telemetry, GPS spoofing detection, fault tolerance.

## Invariants
- Node 24 LTS, TypeScript strict, ESM. Runtime dependencies: none (`node:dgram`, `node:crypto`, `node:worker_threads`, `node:test`).
- Every datagram is exactly 48 bytes. Layout is defined only in `docs/protocol.md`.
- Never invent crypto. Handshake is Noise_KK_25519_ChaChaPoly_SHA256; data packets use ChaCha20-Poly1305.
- Never log or commit private keys.
- Drop invalid packets silently and count them; never throw on network input.
- Prefer arrow functions for function declarations and class methods. Keep constructors and accessors, and use other forms when required to preserve semantics such as hoisting, dynamic `this`, or prototype behavior.
- Explicitly type function parameters, return values, and local variables where TypeScript permits it; infer `for...of` and `for...in` bindings from their collections.

## Layout
`src/protocol` `src/crypto` `src/net` `src/workers` `src/c2` `src/drone` `src/detection` `test/`

## Context discipline
- Read only the files named in your task. Do not scan the repo.
- Project state lives in `docs/STATUS.md`, phases in `docs/phases.md`.
- Reports are at most 10 lines. Never paste file contents or full test logs.
