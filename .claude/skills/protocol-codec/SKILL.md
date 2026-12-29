---
name: protocol-codec
description: Rules for encoding and decoding the 48-byte UDP packets. Use for work in src/protocol or src/net.
---

Contract: `docs/protocol.md`. If code and contract disagree, stop and report; do not edit the contract silently.

- Follow the arrow-function and explicit-type conventions in `CLAUDE.md`.
- One `PACKET_SIZE = 48` and one offset table in `src/protocol/layout.ts`; no magic offsets elsewhere.
- Use `Buffer.readUInt16BE` and friends. No JSON, no dependencies.
- `decode` returns `{ ok: true, packet } | { ok: false, reason }` and checks length, version, type first.
- Encoders write into a zero-filled buffer (`Buffer.alloc`), so reserved bytes never leak memory.
- Clamp or reject out-of-range values before writing; Node throws on overflow.
- A received buffer may be a view into a larger pool: copy before keeping it or transferring it to a worker.
