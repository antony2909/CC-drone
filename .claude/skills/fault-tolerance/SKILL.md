---
name: fault-tolerance
description: Rules for heartbeats, retries, failsafe and recovery. Use for work on link loss, worker crashes or command delivery.
---

- Follow the arrow-function and explicit-type conventions in `CLAUDE.md`.
- Heartbeat 1 Hz both ways. Link DEGRADED after 3 s silent, LOST after 10 s; values in one config file.
- Commands: retry with exponential backoff (200 ms, doubling, max 5), same cmdId, expire by ttlMs, report failure to the operator.
- Drone on LOST: HOLD, then RTL after a configurable delay. If GPS is SPOOFED, never RTL by GPS: hold or land on inertial/baro data.
- Handshake retries use backoff with jitter so a swarm does not reconnect all at once.
- Worker exit: main respawns it and triggers new handshakes for its shard.
- Time and randomness are injected, so tests are deterministic. Simulate loss with a wrapper around the socket.
