---
name: workers
description: Rules for the worker_threads architecture of the ground station. Use for work in src/workers or src/c2.
---

- Follow the arrow-function and explicit-type conventions in `CLAUDE.md`.
- Main thread: UDP socket, routing, swarm-wide checks, operator commands.
- Workers: shard = senderId % N. A drone's keys, seq, replay window and detector state live in exactly one worker.
- Start with `postMessage`, batching packets per event-loop tick, with copied transferable ArrayBuffers.
- Move to a SharedArrayBuffer ring buffer only if the benchmark shows messaging is the bottleneck. Crypto on 48 bytes is cheap, so measure first.
- Messages are a typed discriminated union in `src/workers/messages.ts`.
- Bounded queues: drop oldest telemetry under load, never drop commands or alerts.
- A restarted worker has no session: it forces a new handshake with a higher epoch. Never restore seq from memory.
