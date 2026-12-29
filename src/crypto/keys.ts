import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import { readFileSync } from "node:fs";

const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

export const generateX25519KeyPair = (): { privateKey: KeyObject; publicKey: KeyObject } => {
  return generateKeyPairSync("x25519");
};

export const x25519PrivateKeyFromRaw = (raw: Uint8Array): KeyObject => {
  if (raw.length !== 32) throw new RangeError("X25519 private key must be 32 bytes");
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw]),
    format: "der",
    type: "pkcs8",
  });
};

export const x25519PublicKeyFromRaw = (raw: Uint8Array): KeyObject | null => {
  if (raw.length !== 32) return null;
  try {
    return createPublicKey({
      key: { kty: "OKP", crv: "X25519", x: Buffer.from(raw).toString("base64url") },
      format: "jwk",
    });
  } catch {
    return null;
  }
};

export const x25519PublicKeyRaw = (key: KeyObject): Buffer => {
  if (key.asymmetricKeyType !== "x25519") throw new TypeError("expected an X25519 key");
  const publicKey: KeyObject = key.type === "private" ? createPublicKey(key) : key;
  if (publicKey.type !== "public") throw new TypeError("expected an X25519 key");
  const { x }: JsonWebKey = publicKey.export({ format: "jwk" });
  if (!x) throw new TypeError("invalid X25519 public key");
  return Buffer.from(x, "base64url");
};

export const loadX25519PrivateKey = (path: string): KeyObject => {
  const key: KeyObject = createPrivateKey(readFileSync(path));
  if (key.type !== "private" || key.asymmetricKeyType !== "x25519") {
    throw new TypeError("expected an X25519 private key");
  }
  return key;
};

export const loadX25519PublicKey = (path: string): KeyObject => {
  const key: KeyObject = createPublicKey(readFileSync(path));
  if (key.asymmetricKeyType !== "x25519") throw new TypeError("expected an X25519 public key");
  return key;
};
