import { strict as assert } from "node:assert";
import { createCipheriv, generateKeyPairSync, type CipherChaCha20Poly1305, type KeyPairKeyObjectResult } from "node:crypto";
import { test } from "node:test";
import { DataSession, ReplayWindow } from "../src/crypto/session.ts";
import { NoiseKKHandshake, type NoiseKKSplit } from "../src/crypto/noise.ts";
import { encodePacket } from "../src/protocol/packet.ts";

const forward = Buffer.alloc(32, 0x11);
const reverse = Buffer.alloc(32, 0x22);

const sessions = (): { sender: DataSession; receiver: DataSession; } => {
  return {
    sender: new DataSession({ sendKey: forward, receiveKey: reverse, senderId: 7, peerId: 0, epoch: 0x1234 }),
    receiver: new DataSession({ sendKey: reverse, receiveKey: forward, senderId: 0, peerId: 7, epoch: 0x1234 }),
  };
};

test("data packets have authenticated headers, encrypted payloads and the specified nonce", (): void => {
  const { sender, receiver }: { sender: DataSession; receiver: DataSession; } = sessions();
  const packet: Buffer = sender.seal({ type: "HEARTBEAT", timeMs: 42, flags: 3, payload: { state: 9 } });
  const plaintext: Buffer = encodePacket({
    type: "HEARTBEAT", timeMs: 42, flags: 3, payload: { state: 9 },
    senderId: 7, destId: 0, epoch: 0x1234, seq: 0,
  });
  assert.equal(packet.length, 48);
  assert.deepEqual(packet.subarray(0, 16), plaintext.subarray(0, 16));
  assert.notDeepEqual(packet.subarray(16, 32), plaintext.subarray(16, 32));
  const nonce: Buffer = Buffer.from("123400070000000000000000", "hex");
  const cipher: CipherChaCha20Poly1305 = createCipheriv("chacha20-poly1305", forward, nonce, { authTagLength: 16 });
  cipher.setAAD(plaintext.subarray(0, 16), { plaintextLength: 16 });
  assert.deepEqual(packet.subarray(16), Buffer.concat([
    cipher.update(plaintext.subarray(16, 32)), cipher.final(), cipher.getAuthTag(),
  ]));
  assert.deepEqual(receiver.open(packet), {
    type: "HEARTBEAT", timeMs: 42, flags: 3, payload: { state: 9 },
    senderId: 7, destId: 0, epoch: 0x1234, seq: 0,
  });
  const second: Buffer = sender.seal({ type: "ACK", timeMs: 43, payload: { cmdId: 12, result: 1 } });
  assert.equal(second.length, 48);
  assert.equal(second.readUInt32BE(8), 1);
  const secondPlaintext: Buffer = encodePacket({
    type: "ACK", timeMs: 43, payload: { cmdId: 12, result: 1 },
    senderId: 7, destId: 0, epoch: 0x1234, seq: 1,
  });
  const secondCipher: CipherChaCha20Poly1305 = createCipheriv("chacha20-poly1305", forward,
    Buffer.from("123400070000000100000000", "hex"), { authTagLength: 16 });
  secondCipher.setAAD(secondPlaintext.subarray(0, 16), { plaintextLength: 16 });
  assert.deepEqual(second.subarray(16), Buffer.concat([
    secondCipher.update(secondPlaintext.subarray(16, 32)), secondCipher.final(), secondCipher.getAuthTag(),
  ]));
  assert.equal(receiver.open(second)?.seq, 1);
});

test("changing any byte rejects the datagram without consuming its sequence", (): void => {
  const { sender, receiver }: { sender: DataSession; receiver: DataSession; } = sessions();
  const packet: Buffer = sender.seal({ type: "ALERT", timeMs: 100, payload: { code: 2, score: 3, evidence: 5 } });
  for (let i: number = 0; i < packet.length; i++) {
    const changed: Buffer = Buffer.from(packet);
    changed[i] ^= 1;
    assert.equal(receiver.open(changed), null, `byte ${i}`);
  }
  assert.equal(receiver.open(packet)?.seq, 0);
  assert.equal(receiver.open(packet), null);
  assert.equal(receiver.open(packet.subarray(0, 47)), null);
  assert.equal(receiver.open(Buffer.concat([packet, Buffer.alloc(1)])), null);
});

test("replay window allows unseen packets up to 63 behind and rejects older or repeated packets", (): void => {
  const { sender, receiver }: { sender: DataSession; receiver: DataSession; } = sessions();
  const packets: Buffer[] = Array.from({ length: 70 }, (_: unknown, timeMs: number): Buffer =>
    sender.seal({ type: "HEARTBEAT", timeMs, payload: { state: 1 } }));
  assert.equal(receiver.open(packets[64])?.seq, 64);
  assert.equal(receiver.open(packets[1])?.seq, 1);
  assert.equal(receiver.open(packets[0]), null);
  assert.equal(receiver.open(packets[1]), null);
  assert.equal(receiver.open(packets[63])?.seq, 63);
  assert.equal(receiver.open(packets[65])?.seq, 65);
  const forged: Buffer = Buffer.from(packets[69]);
  forged[47] ^= 1;
  assert.equal(receiver.open(forged), null);
  assert.equal(receiver.open(packets[2])?.seq, 2);
  assert.equal(receiver.open(packets[69])?.seq, 69);
});

test("replay window handles large jumps and sequence boundaries", (): void => {
  const window: ReplayWindow = new ReplayWindow();
  assert.equal(window.canAccept(-1), false);
  assert.equal(window.canAccept(1.5), false);
  assert.equal(window.canAccept(0x100000000), false);
  assert.equal(window.accept(0), true);
  assert.equal(window.accept(64), true);
  assert.equal(window.accept(0), false);
  assert.equal(window.accept(1), true);
  assert.equal(window.accept(0xffffffff), true);
  assert.equal(window.accept(0xffffffc0), true);
  assert.equal(window.accept(0xffffffbf), false);
  assert.equal(window.accept(0xffffffff), false);
});

test("replay window functions retain their instance when passed as callbacks", (): void => {
  const first: ReplayWindow = new ReplayWindow();
  const second: ReplayWindow = new ReplayWindow();
  const accept: (seq: number) => boolean = first.accept;
  assert.equal(accept(1), true);
  assert.equal(accept(1), false);
  assert.equal(second.canAccept(1), true);
});

test("wrong keys, sender, recipient and epoch do not consume the receive sequence", (): void => {
  const { sender, receiver }: { sender: DataSession; receiver: DataSession; } = sessions();
  const wrongKey: DataSession = new DataSession({
    sendKey: Buffer.alloc(32, 0x33), receiveKey: reverse, senderId: 7, peerId: 0, epoch: 0x1234,
  });
  const wrongSender: DataSession = new DataSession({ sendKey: forward, receiveKey: reverse, senderId: 8, peerId: 0, epoch: 0x1234 });
  const wrongDest: DataSession = new DataSession({ sendKey: forward, receiveKey: reverse, senderId: 7, peerId: 1, epoch: 0x1234 });
  const wrongEpoch: DataSession = new DataSession({ sendKey: forward, receiveKey: reverse, senderId: 7, peerId: 0, epoch: 0x1235 });
  const message: { type: "HEARTBEAT"; timeMs: number; payload: { state: number; }; } = { type: "HEARTBEAT" as const, timeMs: 0, payload: { state: 1 } };
  for (const other of [wrongKey, wrongSender, wrongDest, wrongEpoch]) {
    assert.equal(receiver.open(other.seal(message)), null);
  }
  assert.equal(receiver.open(sender.seal(message))?.seq, 0);
});

test("the sender owns sequence and session copies key material", (): void => {
  const sendKey: Buffer = Buffer.from(forward);
  const receiveKey: Buffer = Buffer.from(forward);
  const sender: DataSession = new DataSession({ sendKey, receiveKey: reverse, senderId: 7, peerId: 0, epoch: 0x1234 });
  const receiver: DataSession = new DataSession({ sendKey: reverse, receiveKey, senderId: 0, peerId: 7, epoch: 0x1234 });
  sendKey.fill(0);
  receiveKey.fill(0);
  const input: { type: "HEARTBEAT"; timeMs: number; payload: { state: number; }; senderId: number; destId: number; epoch: number; seq: number; } = {
    type: "HEARTBEAT" as const, timeMs: 1, payload: { state: 1 },
    senderId: 99, destId: 99, epoch: 99, seq: 100,
  };
  assert.equal(receiver.open(sender.seal(input))?.seq, 0);
  assert.equal(receiver.open(sender.seal(input))?.seq, 1);
  assert.throws((): DataSession => new DataSession({
    sendKey: Buffer.alloc(31), receiveKey: reverse, senderId: 7, peerId: 0, epoch: 0,
  }), RangeError);
});

test("Noise split keys interoperate in both data directions", (): void => {
  const drone: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const station: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const initiator: NoiseKKHandshake = new NoiseKKHandshake({ role: "initiator", localStatic: drone.privateKey, remoteStatic: station.publicKey });
  const responder: NoiseKKHandshake = new NoiseKKHandshake({ role: "responder", localStatic: station.privateKey, remoteStatic: drone.publicKey });
  const hello: Buffer | null = initiator.writeMessage();
  assert.ok(hello);
  assert.ok(responder.readMessage(hello));
  const ack: Buffer | null = responder.writeMessage();
  assert.ok(ack);
  assert.ok(initiator.readMessage(ack));
  const droneKeys: NoiseKKSplit | null = initiator.split();
  const stationKeys: NoiseKKSplit | null = responder.split();
  assert.ok(droneKeys);
  assert.ok(stationKeys);
  const droneSession: DataSession = new DataSession({ ...droneKeys, senderId: 7, peerId: 0, epoch: 1 });
  const stationSession: DataSession = new DataSession({ ...stationKeys, senderId: 0, peerId: 7, epoch: 1 });
  assert.equal(stationSession.open(droneSession.seal({
    type: "HEARTBEAT", timeMs: 0, payload: { state: 1 },
  }))?.senderId, 7);
  assert.equal(droneSession.open(stationSession.seal({
    type: "HEARTBEAT", timeMs: 1, payload: { state: 2 },
  }))?.senderId, 0);
});

test("Noise KK rejects a peer configured with a wrong static key", (): void => {
  const drone: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const station: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const impostor: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const initiator: NoiseKKHandshake = new NoiseKKHandshake({ role: "initiator", localStatic: drone.privateKey, remoteStatic: station.publicKey });
  const responder: NoiseKKHandshake = new NoiseKKHandshake({ role: "responder", localStatic: station.privateKey, remoteStatic: impostor.publicKey });
  const hello: Buffer | null = initiator.writeMessage();
  assert.ok(hello);
  assert.equal(responder.readMessage(hello), null);
  assert.equal(responder.split(), null);
});
