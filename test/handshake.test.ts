import { strict as assert } from "node:assert";
import { generateKeyPairSync, type KeyPairKeyObjectResult } from "node:crypto";
import { test } from "node:test";
import { HandshakeCoordinator, HandshakeReassembler, type HandshakeResult } from "../src/crypto/handshake.ts";
import { encodeHandshakePackets } from "../src/protocol/packet.ts";

type Packets = [Buffer, Buffer];

const peers = (lastConfirmedEpoch: number = -1): { initiator: HandshakeCoordinator; responder: HandshakeCoordinator; savedDrone: number[]; savedStation: number[]; } => {
  const drone: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const station: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const savedDrone: number[] = [];
  const savedStation: number[] = [];
  const initiator: HandshakeCoordinator = new HandshakeCoordinator({
    role: "initiator", localId: 7, peerId: 0,
    localStatic: drone.privateKey, remoteStatic: station.publicKey,
    lastConfirmedEpoch, persistConfirmedEpoch: (epoch: number): void => { savedDrone.push(epoch); },
  });
  const responder: HandshakeCoordinator = new HandshakeCoordinator({
    role: "responder", localId: 0, peerId: 7,
    localStatic: station.privateKey, remoteStatic: drone.publicKey,
    lastConfirmedEpoch, persistConfirmedEpoch: (epoch: number): void => { savedStation.push(epoch); },
  });
  return { initiator, responder, savedDrone, savedStation };
};

const deliver = (peer: HandshakeCoordinator, packets: [Buffer, Buffer]): HandshakeResult | null => {
  assert.equal(peer.acceptHandshake(packets[0]), null);
  return peer.acceptHandshake(packets[1]);
};

const ack = (result: HandshakeResult | null): [Buffer, Buffer] => {
  assert.ok(result && result.type === "helloAck");
  return result.packets;
};

const established = (result: HandshakeResult | null): Buffer => {
  assert.ok(result && result.type === "established");
  return result.heartbeat;
};

test("reassembly handles ordering, duplicates, timeout and higher epochs", (): void => {
  let now: number = 0;
  const reassembler: HandshakeReassembler = new HandshakeReassembler((): number => now);
  const make = (senderId: number, epoch: number): [Buffer, Buffer] => encodeHandshakePackets("HELLO",
    { senderId, destId: 0, epoch }, Buffer.alloc(48, epoch));
  const a: [Buffer, Buffer] = make(7, 1);
  const b: [Buffer, Buffer] = make(7, 2);
  const other: [Buffer, Buffer] = make(8, 1);
  assert.equal(reassembler.accept(a[1]), null);
  assert.equal(reassembler.accept(a[1]), null);
  assert.equal(reassembler.accept(other[0]), null);
  assert.equal(reassembler.accept(a[0])?.message.equals(Buffer.alloc(48, 1)), true);
  assert.equal(reassembler.accept(other[1])?.senderId, 8);

  assert.equal(reassembler.accept(a[0]), null);
  now = 1_999;
  assert.equal(reassembler.accept(a[0]), null);
  now = 2_000;
  assert.equal(reassembler.accept(a[1]), null);
  assert.equal(reassembler.accept(b[0]), null);
  assert.equal(reassembler.accept(a[0]), null);
  assert.equal(reassembler.accept(b[1])?.epoch, 2);
});

test("invalid fragments do not throw or corrupt a pending message", (): void => {
  const reassembler: HandshakeReassembler = new HandshakeReassembler();
  const packets: [Buffer, Buffer] = encodeHandshakePackets("HELLO", { senderId: 7, destId: 0, epoch: 1 }, Buffer.alloc(48, 9));
  const badPadding: Buffer = Buffer.from(packets[1]);
  badPadding[47] = 1;
  const badFlag: Buffer = Buffer.from(packets[0]);
  badFlag[1] = 2;
  const badSeq: Buffer = Buffer.from(packets[0]);
  badSeq[11] = 1;
  assert.equal(reassembler.accept(packets[0]), null);
  for (const bad of [Buffer.alloc(1), badPadding, badFlag, badSeq]) {
    assert.doesNotThrow((): void => assert.equal(reassembler.accept(bad), null));
  }
  const conflicting: Buffer = Buffer.from(packets[0]);
  conflicting[16] ^= 1;
  assert.equal(reassembler.accept(conflicting), null);
  assert.equal(reassembler.accept(packets[1])?.message.equals(Buffer.alloc(48, 9)), true);
});

test("lost ACK retries return identical bytes, even after confirmation; replay cannot replace the session", (): void => {
  const { initiator, responder, savedDrone, savedStation }: { initiator: HandshakeCoordinator; responder: HandshakeCoordinator; savedDrone: number[]; savedStation: number[]; } = peers();
  const hello: Packets = initiator.start(1)!;
  const firstAck: [Buffer, Buffer] = ack(deliver(responder, hello));
  assert.deepEqual(initiator.start(1), hello);
  assert.deepEqual(ack(deliver(responder, hello)), firstAck);
  const heartbeat: Buffer = established(deliver(initiator, firstAck));
  assert.equal(responder.activeEpoch, undefined);
  assert.equal(responder.openData(heartbeat)?.type, "HEARTBEAT");
  assert.equal(responder.activeEpoch, 1);
  assert.deepEqual(savedDrone, [1]);
  assert.deepEqual(savedStation, [1]);
  assert.deepEqual(ack(deliver(responder, hello)), firstAck);
  const forged: [Buffer, Buffer] = [Buffer.from(hello[0]), Buffer.from(hello[1])] as [Buffer, Buffer];
  forged[0][16] ^= 1;
  assert.equal(deliver(responder, forged), null);
  assert.equal(responder.activeEpoch, 1);
  assert.deepEqual(savedStation, [1]);
  assert.equal(initiator.start(1), null);
});

test("station retains its old session until valid data on the higher epoch", (): void => {
  const { initiator, responder, savedStation }: { initiator: HandshakeCoordinator; responder: HandshakeCoordinator; savedDrone: number[]; savedStation: number[]; } = peers();
  const first: Packets = initiator.start(1)!;
  const heartbeat1: Buffer = established(deliver(initiator, ack(deliver(responder, first))));
  assert.ok(responder.openData(heartbeat1));

  const second: Packets = initiator.start(2)!;
  const secondAck: [Buffer, Buffer] = ack(deliver(responder, second));
  assert.equal(responder.activeEpoch, 1);
  const oldPacket: Buffer | null = responder.sealData({ type: "HEARTBEAT", timeMs: 1, payload: { state: 1 } });
  assert.ok(oldPacket && initiator.openData(oldPacket));
  const heartbeat2: Buffer = established(deliver(initiator, secondAck));
  const forged: Buffer = Buffer.from(heartbeat2);
  forged[47] ^= 1;
  assert.equal(responder.openData(forged), null);
  assert.equal(responder.activeEpoch, 1);
  assert.equal(responder.openData(heartbeat2)?.type, "HEARTBEAT");
  assert.equal(responder.activeEpoch, 2);
  assert.equal(responder.openData(heartbeat2), null);
  assert.deepEqual(savedStation, [1, 2]);
});

test("only higher authenticated handshakes replace pending sessions", (): void => {
  const { initiator, responder }: { initiator: HandshakeCoordinator; responder: HandshakeCoordinator; savedDrone: number[]; savedStation: number[]; } = peers();
  const low: Packets = initiator.start(1)!;
  const lowAck: [Buffer, Buffer] = ack(deliver(responder, low));
  const high: Packets = initiator.start(2)!;
  assert.equal(initiator.start(1), null);
  const invalidHigh: [Buffer, Buffer] = [Buffer.from(high[0]), Buffer.from(high[1])] as [Buffer, Buffer];
  invalidHigh[1][16] ^= 1;
  assert.equal(deliver(responder, invalidHigh), null);
  assert.deepEqual(ack(deliver(responder, low)), lowAck);
  const highAck: [Buffer, Buffer] = ack(deliver(responder, high));
  assert.equal(deliver(responder, low), null);
  const invalidAck: [Buffer, Buffer] = [Buffer.from(highAck[0]), Buffer.from(highAck[1])] as [Buffer, Buffer];
  invalidAck[1][16] ^= 1;
  assert.equal(deliver(initiator, invalidAck), null);
  assert.deepEqual(initiator.start(2), high);
  const heartbeat: Buffer = established(deliver(initiator, highAck));
  assert.ok(responder.openData(heartbeat));
});

test("unknown senders, wrong destinations and hostile keys are dropped", (): void => {
  const { initiator, responder }: { initiator: HandshakeCoordinator; responder: HandshakeCoordinator; savedDrone: number[]; savedStation: number[]; } = peers();
  const hello: Packets = initiator.start(1)!;
  const unknown: Buffer = Buffer.from(hello[0]);
  unknown.writeUInt16BE(8, 2);
  const wrongDestination: Buffer = Buffer.from(hello[0]);
  wrongDestination.writeUInt16BE(1, 4);
  assert.equal(responder.acceptHandshake(unknown), null);
  assert.equal(responder.acceptHandshake(wrongDestination), null);
  const hostile: [Buffer, Buffer] = encodeHandshakePackets("HELLO", { senderId: 7, destId: 0, epoch: 1 }, Buffer.alloc(48));
  assert.doesNotThrow((): void => assert.equal(deliver(responder, hostile), null));
  const response: [Buffer, Buffer] = ack(deliver(responder, hello));
  response[0][16] ^= 1;
  assert.notDeepEqual(ack(deliver(responder, hello)), response);
});

test("persisted epoch rejects stale HELLO and persistence failure prevents promotion", (): void => {
  const { initiator, responder }: { initiator: HandshakeCoordinator; responder: HandshakeCoordinator; savedDrone: number[]; savedStation: number[]; } = peers(3);
  assert.equal(initiator.start(3), null);
  const stale: [Buffer, Buffer] = encodeHandshakePackets("HELLO", { senderId: 7, destId: 0, epoch: 3 }, Buffer.alloc(48));
  assert.equal(deliver(responder, stale), null);

  const drone: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const station: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const client: HandshakeCoordinator = new HandshakeCoordinator({
    role: "initiator", localId: 7, peerId: 0, localStatic: drone.privateKey, remoteStatic: station.publicKey,
    lastConfirmedEpoch: -1, persistConfirmedEpoch: (): void => {},
  });
  let fail: boolean = true;
  const server: HandshakeCoordinator = new HandshakeCoordinator({
    role: "responder", localId: 0, peerId: 7, localStatic: station.privateKey, remoteStatic: drone.publicKey,
    lastConfirmedEpoch: -1, persistConfirmedEpoch: (): void => { if (fail) throw new Error("storage"); },
  });
  const hello: Packets = client.start(1)!;
  const heartbeat: Buffer = established(deliver(client, ack(deliver(server, hello))));
  assert.equal(server.openData(heartbeat), null);
  assert.equal(server.activeEpoch, undefined);
  fail = false;
  const next: Buffer = client.sealData({ type: "HEARTBEAT", timeMs: 2, payload: { state: 0 } })!;
  assert.ok(server.openData(next));
  assert.equal(server.activeEpoch, 1);
});
