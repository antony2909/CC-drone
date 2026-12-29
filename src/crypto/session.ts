import { createCipheriv, createDecipheriv, type CipherChaCha20Poly1305, type DecipherChaCha20Poly1305 } from "node:crypto";
import { HEADER_SIZE, PACKET_OFFSETS, PACKET_SIZE, PAYLOAD_SIZE, TAG_SIZE } from "../protocol/layout.ts";
import { decodePacket, encodePacket, PACKET_TYPES, type DataPacket, type DecodeResult } from "../protocol/packet.ts";

const MAX_SEQ = 0xffffffff;
const WINDOW_MASK = (1n << 64n) - 1n;

const isSequence = (seq: number): boolean => {
  return Number.isInteger(seq) && seq >= 0 && seq <= MAX_SEQ;
};

/** A receive window; call accept only after authenticating the packet. */
export class ReplayWindow {
  #highest = -1;
  #seen = 0n;

  canAccept = (seq: number): boolean => {
    if (!isSequence(seq)) return false;
    if (seq > this.#highest) return true;
    const distance: number = this.#highest - seq;
    return distance < 64 && (this.#seen & (1n << BigInt(distance))) === 0n;
  };

  accept = (seq: number): boolean => {
    if (!this.canAccept(seq)) return false;
    if (seq > this.#highest) {
      const shift: number = seq - this.#highest;
      this.#seen = shift >= 64 ? 1n : ((this.#seen << BigInt(shift)) | 1n) & WINDOW_MASK;
      this.#highest = seq;
    } else {
      this.#seen |= 1n << BigInt(this.#highest - seq);
    }
    return true;
  };
}

export interface DataSessionOptions {
  sendKey: Uint8Array;
  receiveKey: Uint8Array;
  senderId: number;
  peerId: number;
  epoch: number;
}

type OutgoingPacket<T = DataPacket> = T extends DataPacket
  ? Omit<T, "senderId" | "destId" | "epoch" | "seq">
  : never;

const checkId = (value: number, name: string): void => {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RangeError(`${name} must be a 16-bit unsigned integer`);
  }
};

const nonceFor = (header: Buffer): Buffer => {
  const nonce: Buffer = Buffer.alloc(12);
  header.copy(nonce, 0, PACKET_OFFSETS.epoch, PACKET_OFFSETS.epoch + 2);
  header.copy(nonce, 2, PACKET_OFFSETS.senderId, PACKET_OFFSETS.senderId + 2);
  header.copy(nonce, 4, PACKET_OFFSETS.seq, PACKET_OFFSETS.seq + 4);
  return nonce;
};

/**
 * One session owns the outgoing sequence and incoming replay window.
 * Create exactly one sender per key/epoch/senderId and use fresh keys after restart.
 */
export class DataSession {
  readonly #sendKey: Buffer;
  readonly #receiveKey: Buffer;
  readonly #senderId: number;
  readonly #peerId: number;
  readonly #epoch: number;
  readonly #window = new ReplayWindow();
  #nextSeq = 0;

  constructor(options: DataSessionOptions) {
    if (options.sendKey.length !== 32 || options.receiveKey.length !== 32) {
      throw new RangeError("session keys must be 32 bytes");
    }
    checkId(options.senderId, "senderId");
    checkId(options.peerId, "peerId");
    checkId(options.epoch, "epoch");
    this.#sendKey = Buffer.from(options.sendKey);
    this.#receiveKey = Buffer.from(options.receiveKey);
    this.#senderId = options.senderId;
    this.#peerId = options.peerId;
    this.#epoch = options.epoch;
  }

  seal = (packet: OutgoingPacket): Buffer => {
    if (this.#nextSeq > MAX_SEQ) throw new RangeError("sequence exhausted; rekey required");
    const typeId: 3 | 4 | 5 | 6 | 7 | 8 = PACKET_TYPES[packet.type];
    if (!Number.isInteger(typeId) || typeId < PACKET_TYPES.TELEMETRY || typeId > PACKET_TYPES.ALERT) {
      throw new RangeError("a data packet type is required");
    }
    const plaintext: Buffer = encodePacket({
      ...packet,
      senderId: this.#senderId,
      destId: this.#peerId,
      epoch: this.#epoch,
      seq: this.#nextSeq,
    } as DataPacket);
    // Reserve the nonce even if encryption fails.
    this.#nextSeq++;
    const header: Buffer = plaintext.subarray(0, HEADER_SIZE);
    const cipher: CipherChaCha20Poly1305 = createCipheriv("chacha20-poly1305", this.#sendKey, nonceFor(header), { authTagLength: TAG_SIZE });
    cipher.setAAD(header, { plaintextLength: PAYLOAD_SIZE });
    const encrypted: Buffer = Buffer.concat([
      cipher.update(plaintext.subarray(HEADER_SIZE, HEADER_SIZE + PAYLOAD_SIZE)),
      cipher.final(),
    ]);
    return Buffer.concat([header, encrypted, cipher.getAuthTag()]);
  };

  open = (input: Uint8Array): DataPacket | null => {
    if (input.length !== PACKET_SIZE) return null;
    const bytes: Buffer = Buffer.from(input);
    if (bytes.readUInt16BE(PACKET_OFFSETS.senderId) !== this.#peerId
      || bytes.readUInt16BE(PACKET_OFFSETS.destId) !== this.#senderId
      || bytes.readUInt16BE(PACKET_OFFSETS.epoch) !== this.#epoch) return null;
    const seq: number = bytes.readUInt32BE(PACKET_OFFSETS.seq);
    if (!this.#window.canAccept(seq)) return null;

    try {
      const header: Buffer = bytes.subarray(0, HEADER_SIZE);
      const decipher: DecipherChaCha20Poly1305 = createDecipheriv("chacha20-poly1305", this.#receiveKey, nonceFor(header), { authTagLength: TAG_SIZE });
      decipher.setAAD(header, { plaintextLength: PAYLOAD_SIZE });
      decipher.setAuthTag(bytes.subarray(HEADER_SIZE + PAYLOAD_SIZE));
      const payload: Buffer = Buffer.concat([
        decipher.update(bytes.subarray(HEADER_SIZE, HEADER_SIZE + PAYLOAD_SIZE)),
        decipher.final(),
      ]);
      const decoded: DecodeResult = decodePacket(Buffer.concat([header, payload, Buffer.alloc(TAG_SIZE)]));
      if (!decoded.ok || !("payload" in decoded.packet)) return null;
      this.#window.accept(seq);
      return decoded.packet;
    } catch {
      return null;
    }
  };
}
