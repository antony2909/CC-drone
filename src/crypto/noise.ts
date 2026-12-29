import {
  createCipheriv,
  createDecipheriv,
  createHash,
  diffieHellman,
  hkdfSync,
  type CipherChaCha20Poly1305,
  type DecipherChaCha20Poly1305,
  type Hash,
  type KeyObject,
} from "node:crypto";
import { generateX25519KeyPair, x25519PublicKeyFromRaw, x25519PublicKeyRaw } from "./keys.ts";

const NAME = Buffer.from("Noise_KK_25519_ChaChaPoly_SHA256");
const MAX_NONCE = (1n << 64n) - 1n;
const MAX_MESSAGE = 65535;

const hash = (...parts: Uint8Array[]): Buffer => {
  const h: Hash = createHash("sha256");
  for (const part of parts) h.update(part);
  return h.digest();
};

const derive = (chainingKey: Buffer, input: Uint8Array): [Buffer, Buffer] => {
  const output: Buffer = Buffer.from(hkdfSync("sha256", input, chainingKey, Buffer.alloc(0), 64));
  return [output.subarray(0, 32), output.subarray(32)];
};

/** Noise transport CipherState, not the application's datagram nonce format. */
export class NoiseCipherState {
  private readonly key: Buffer;
  private nonce = 0n;

  constructor(key: Uint8Array) {
    if (key.length !== 32) throw new RangeError("Noise cipher key must be 32 bytes");
    this.key = Buffer.from(key);
  }

  encrypt = (plaintext: Uint8Array, aad: Uint8Array = Buffer.alloc(0)): Buffer | null => {
    if (this.nonce >= MAX_NONCE || plaintext.length + 16 > MAX_MESSAGE) return null;
    const nonce: Buffer = Buffer.alloc(12);
    nonce.writeBigUInt64LE(this.nonce, 4);
    const cipher: CipherChaCha20Poly1305 = createCipheriv("chacha20-poly1305", this.key, nonce, { authTagLength: 16 });
    cipher.setAAD(aad, { plaintextLength: plaintext.length });
    const result: Buffer = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    this.nonce++;
    return result;
  };

  decrypt = (ciphertext: Uint8Array, aad: Uint8Array = Buffer.alloc(0)): Buffer | null => {
    if (this.nonce >= MAX_NONCE || ciphertext.length < 16 || ciphertext.length > MAX_MESSAGE) return null;
    try {
      const nonce: Buffer = Buffer.alloc(12);
      nonce.writeBigUInt64LE(this.nonce, 4);
      const bytes: Buffer = Buffer.from(ciphertext);
      const decipher: DecipherChaCha20Poly1305 = createDecipheriv("chacha20-poly1305", this.key, nonce, { authTagLength: 16 });
      decipher.setAAD(aad, { plaintextLength: bytes.length - 16 });
      decipher.setAuthTag(bytes.subarray(bytes.length - 16));
      const result: Buffer = Buffer.concat([decipher.update(bytes.subarray(0, -16)), decipher.final()]);
      this.nonce++;
      return result;
    } catch {
      return null;
    }
  };
}

export interface NoiseKKOptions {
  role: "initiator" | "responder";
  localStatic: KeyObject;
  remoteStatic: KeyObject | Uint8Array;
  prologue?: Uint8Array;
  /** Optional fixed ephemeral private key for interoperability tests. */
  ephemeral?: KeyObject;
}

export interface NoiseKKSplit {
  sendKey: Buffer;
  receiveKey: Buffer;
  handshakeHash: Buffer;
}

/** One-use Noise KK handshake. Invalid peer input returns null and terminates it. */
export class NoiseKKHandshake {
  private readonly role: "initiator" | "responder";
  private readonly localStatic: KeyObject;
  private readonly remoteStatic: KeyObject | null;
  private readonly ephemeral: KeyObject;
  private h: Buffer;
  private ck: Buffer;
  private cipher: NoiseCipherState | null = null;
  private step = 0;
  private failed = false;
  private splitDone = false;

  constructor(options: NoiseKKOptions) {
    this.role = options.role;
    this.localStatic = options.localStatic;
    this.ephemeral = options.ephemeral ?? generateX25519KeyPair().privateKey;
    this.remoteStatic = options.remoteStatic instanceof Uint8Array
      ? x25519PublicKeyFromRaw(options.remoteStatic)
      : options.remoteStatic;
    this.h = NAME.length <= 32 ? Buffer.concat([NAME, Buffer.alloc(32 - NAME.length)]) : hash(NAME);
    this.ck = Buffer.from(this.h);
    try {
      if ((this.role !== "initiator" && this.role !== "responder")
        || this.localStatic.type !== "private" || this.localStatic.asymmetricKeyType !== "x25519"
        || this.ephemeral.type !== "private" || this.ephemeral.asymmetricKeyType !== "x25519"
        || !this.remoteStatic || this.remoteStatic.type !== "public"
        || this.remoteStatic.asymmetricKeyType !== "x25519") throw new TypeError("invalid key");
      this.mixHash(options.prologue ?? Buffer.alloc(0));
      const local: Buffer = x25519PublicKeyRaw(this.localStatic);
      const remote: Buffer = x25519PublicKeyRaw(this.remoteStatic);
      this.mixHash(this.role === "initiator" ? local : remote);
      this.mixHash(this.role === "initiator" ? remote : local);
    } catch {
      this.failed = true;
    }
  }

  private mixHash = (data: Uint8Array): void => {
    this.h = hash(this.h, data);
  };

  private mixDh = (privateKey: KeyObject, publicKey: KeyObject): void => {
    const [ck, key]: [Buffer, Buffer] = derive(this.ck, diffieHellman({ privateKey, publicKey }));
    this.ck = ck;
    this.cipher = new NoiseCipherState(key);
  };

  private processTokens = (remoteEphemeral: KeyObject): void => {
    if (!this.remoteStatic) throw new TypeError("invalid remote static key");
    if (this.step === 0) {
      if (this.role === "initiator") this.mixDh(this.ephemeral, this.remoteStatic);
      else this.mixDh(this.localStatic, remoteEphemeral);
      this.mixDh(this.localStatic, this.remoteStatic);
    } else {
      this.mixDh(this.ephemeral, remoteEphemeral);
      if (this.role === "initiator") this.mixDh(this.localStatic, remoteEphemeral);
      else this.mixDh(this.ephemeral, this.remoteStatic);
    }
  };

  writeMessage = (payload: Uint8Array = Buffer.alloc(0)): Buffer | null => {
    if (this.failed || this.step >= 2 || (this.step === 0) !== (this.role === "initiator")) return null;
    if (payload.length + 48 > MAX_MESSAGE) return null;
    try {
      const publicBytes: Buffer = x25519PublicKeyRaw(this.ephemeral);
      this.mixHash(publicBytes);
      const remoteEphemeral: KeyObject | null = this.step === 0 ? this.remoteStatic : this.peerEphemeral;
      if (!remoteEphemeral) throw new TypeError("missing peer key");
      this.processTokens(remoteEphemeral);
      const encrypted: Buffer | null | undefined = this.cipher?.encrypt(payload, this.h);
      if (!encrypted) throw new Error("encryption failed");
      this.mixHash(encrypted);
      this.step++;
      return Buffer.concat([publicBytes, encrypted]);
    } catch {
      this.failed = true;
      return null;
    }
  };

  private peerEphemeral: KeyObject | null = null;

  readMessage = (message: Uint8Array): Buffer | null => {
    if (this.failed || this.step >= 2 || (this.step === 0) === (this.role === "initiator")) return null;
    if (message.length < 48 || message.length > MAX_MESSAGE) {
      this.failed = true;
      return null;
    }
    try {
      const bytes: Buffer = Buffer.from(message);
      const publicBytes: Buffer = bytes.subarray(0, 32);
      const remoteEphemeral: KeyObject | null = x25519PublicKeyFromRaw(publicBytes);
      if (!remoteEphemeral) throw new TypeError("invalid ephemeral key");
      this.peerEphemeral = remoteEphemeral;
      this.mixHash(publicBytes);
      this.processTokens(remoteEphemeral);
      const encrypted: Buffer = bytes.subarray(32);
      const plaintext: Buffer | null | undefined = this.cipher?.decrypt(encrypted, this.h);
      if (!plaintext) throw new Error("authentication failed");
      this.mixHash(encrypted);
      this.step++;
      return plaintext;
    } catch {
      this.failed = true;
      return null;
    }
  };

  split = (): NoiseKKSplit | null => {
    if (this.failed || this.step !== 2 || this.splitDone) return null;
    this.splitDone = true;
    const [first, second]: [Buffer, Buffer] = derive(this.ck, Buffer.alloc(0));
    return {
      sendKey: Buffer.from(this.role === "initiator" ? first : second),
      receiveKey: Buffer.from(this.role === "initiator" ? second : first),
      handshakeHash: Buffer.from(this.h),
    };
  };
}
