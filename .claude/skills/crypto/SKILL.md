---
name: crypto
description: Rules for static keys, the Noise KK handshake, session keys, AEAD and replay protection. Use for work in src/crypto.
---

Contract: sections "Data packet", "Handshake" and "Replay and retries" of `docs/protocol.md`.

- Follow the arrow-function and explicit-type conventions in `CLAUDE.md`.
- Only `node:crypto`: `generateKeyPairSync('x25519')`, `diffieHellman`, `createHash('sha256')`, `hkdfSync`, `createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 })`.
- Follow the Noise spec (CipherState, SymmetricState, HandshakeState) for KK only. No extra patterns, no shortcuts.
- Noise HKDF = `hkdfSync('sha256', ikm, chainingKey, '', n * 32)`. Handshake nonce = 4 zero bytes | counter u64 little-endian.
- The handshake code accepts any prologue and payload, so published test vectors can run against it.
- Never write test vectors from our own output.
- `diffieHellman` can throw on a hostile public key: catch it and drop the handshake.
- Raw 32-byte public keys: use JWK export/import (`x` field, base64url).
- `open` calls `setAAD(header)` and `setAuthTag`, and discards plaintext unless `final()` succeeds.
- Order on receive: known sender, epoch, replay window check, AEAD open, then update window.
- seq is owned by one sender object; no other code builds a nonce.
- Private keys live in `keys/` (gitignored, mode 0600).
- Every security property needs a negative test.
