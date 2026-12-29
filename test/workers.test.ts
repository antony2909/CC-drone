import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject, type KeyPairKeyObjectResult } from "node:crypto";
import { createSocket, type Socket } from "node:dgram";
import type { AddressInfo } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { test } from "node:test";
import { Station } from "../src/c2/station.ts";
import { HandshakeCoordinator, type HandshakeResult } from "../src/crypto/handshake.ts";
import { PACKET_OFFSETS } from "../src/protocol/layout.ts";
import { PACKET_TYPES, type DataPacket } from "../src/protocol/packet.ts";

type Packets = [Buffer, Buffer];

interface WorkerFixture {
  station: Station;
  drones: Map<number, HandshakeCoordinator>;
  epochs: Map<number, number>;
  received: DataPacket[];
  latencies: number[];
  commands: DataPacket[];
  remote: { address: string; port: number };
  send: (bytes: Uint8Array) => void;
  handshake: (id: number, epoch: number) => Buffer[];
  close: () => Promise<void>;
}

const until = async (predicate: () => boolean, timeout: number = 5_000): Promise<void> => {
  const end: number = Date.now() + timeout;
  while (!predicate()) {
    if (Date.now() >= end) throw new Error("timed out waiting for condition");
    await delay(5);
  }
};

const fixture = async (count: number, workers: number, telemetryQueueLimit: number = 1024, allowPersist: () => boolean = (): boolean => true): Promise<WorkerFixture> => {
  const stationKey: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const keys: KeyPairKeyObjectResult[] = Array.from({ length: count }, (): KeyPairKeyObjectResult => generateKeyPairSync("x25519"));
  const epochs: Map<number, number> = new Map<number, number>();
  const station: Station = new Station({
    workers, privateKey: stationKey.privateKey, telemetryQueueLimit,
    peers: keys.map((key: KeyPairKeyObjectResult, index: number): { id: number; publicKey: KeyObject; } => ({ id: index + 1, publicKey: key.publicKey })),
    loadEpoch: (id: number): number => epochs.get(id) ?? -1,
    persistEpoch: (id: number, epoch: number): void => {
      if (!allowPersist()) throw new Error("storage unavailable");
      epochs.set(id, epoch);
    },
  });
  const socket: Socket = createSocket("udp4");
  await new Promise<void>((resolve: () => void): Socket => socket.bind(0, "127.0.0.1", resolve));
  await station.listen();
  const address: AddressInfo = station.address();
  const remote: { address: string; port: number; } = { address: "127.0.0.1", port: socket.address().port };
  const drones: Map<number, HandshakeCoordinator> = new Map<number, HandshakeCoordinator>();
  const received: DataPacket[] = [];
  const latencies: number[] = [];
  station.on("packet", (packet: DataPacket, latency: number): void => {
    received.push(packet);
    if (packet.type === "TELEMETRY") latencies.push(latency);
  });
  const commands: DataPacket[] = [];
  socket.on("message", (bytes: Buffer): void => {
    const id: number = bytes.readUInt16BE(PACKET_OFFSETS.destId);
    const drone: HandshakeCoordinator | undefined = drones.get(id);
    if (!drone) return;
    if ((bytes[0]! & 0x0f) === PACKET_TYPES.HELLO_ACK) {
      const result: HandshakeResult | null = drone.acceptHandshake(bytes);
      if (result?.type === "established") send(result.heartbeat);
    } else {
      const packet: DataPacket | null = drone.openData(bytes);
      if (!packet) return;
      if (packet.type !== "COMMAND") return;
      commands.push(packet);
      const ack: Buffer | null = drone.sealData({ type: "ACK", timeMs: 0, payload: { cmdId: packet.payload.cmdId, result: 0 } });
      if (ack) send(ack);
    }
  });
  const send = (bytes: Uint8Array): void => {
    socket.send(bytes, address.port, "127.0.0.1");
  };
  for (let i: number = 0; i < count; i++) {
    const id: number = i + 1;
    drones.set(id, new HandshakeCoordinator({
      role: "initiator", localId: id, peerId: 0,
      localStatic: keys[i]!.privateKey, remoteStatic: stationKey.publicKey,
      lastConfirmedEpoch: -1, persistConfirmedEpoch: (): void => {},
    }));
  }
  const handshake = (id: number, epoch: number): Buffer[] => {
    const hello: Packets | null = drones.get(id)!.start(epoch);
    assert.ok(hello);
    hello.forEach(send);
    return hello;
  };
  const close = async (): Promise<void> => {
    await station.close();
    await new Promise<void>((resolve: () => void): Socket => socket.close((): void => resolve()));
  };
  return { station, drones, epochs, received, latencies, commands, remote, send, handshake, close };
};

const telemetry = { lat: 0, lon: 0, altM: 0, vNorth: 0, vEast: 0, vDown: 0, battery: 100 };
const command = { cmdId: 1, opcode: 1 as const, param: 0, lat: 0, lon: 0, altM: 0, ttlMs: 1000 };

test("shards sessions, routes commands and requires a higher epoch after restart", async (t: test.TestContext): Promise<void> => {
  const f: WorkerFixture = await fixture(3, 2);
  t.after(f.close);
  const stale: Buffer[] = f.handshake(1, 0);
  f.handshake(2, 0);
  f.handshake(3, 0);
  await until((): boolean => f.epochs.size === 3);
  await f.station.sendCommand(1, command, 0);
  await until((): boolean => f.commands.length === 1);
  assert.equal(f.commands[0]!.destId, 1);
  await f.station.restartWorker(1);
  await assert.rejects(f.station.sendCommand(1, command, 0), /session/);
  stale.forEach(f.send);
  const old: Buffer | null = f.drones.get(1)!.sealData({ type: "TELEMETRY", timeMs: 1, payload: telemetry });
  assert.ok(old);
  f.send(old);
  await delay(100);
  assert.equal(f.received.filter((packet: DataPacket): boolean => packet.type === "TELEMETRY").length, 0);
  f.handshake(1, 1);
  await until((): boolean => f.epochs.get(1) === 1);
  await f.station.sendCommand(1, command, 1);
  await until((): boolean => f.commands.length === 2);
  await f.station.sendCommand(2, command, 1);
  await until((): boolean => f.commands.length === 3);
});

test("copies batched datagrams, drops oldest telemetry, and preserves alerts and commands", async (t: test.TestContext): Promise<void> => {
  const f: WorkerFixture = await fixture(1, 1, 2);
  t.after(f.close);
  f.handshake(1, 0);
  await until((): boolean => f.epochs.size === 1);
  const drone: HandshakeCoordinator = f.drones.get(1)!;
  for (let i: number = 0; i < 5; i++) {
    const bytes: Buffer | null = drone.sealData({ type: "TELEMETRY", timeMs: i, payload: { ...telemetry, lat: i } });
    assert.ok(bytes);
    f.station.route(bytes, f.remote);
    bytes.fill(0);
  }
  const alert: Buffer | null = drone.sealData({ type: "ALERT", timeMs: 5, payload: { code: 1, score: 2, evidence: 3 } });
  assert.ok(alert);
  f.station.route(alert, f.remote);
  await Promise.all([f.station.sendCommand(1, command, 6), f.station.sendCommand(1, { ...command, cmdId: 2 }, 7)]);
  await until((): boolean => f.commands.length === 2 && f.received.some((packet: DataPacket): boolean => packet.type === "ALERT"));
  const values: number[] = f.received
    .filter((packet: DataPacket): packet is Extract<DataPacket, { type: "TELEMETRY" }> => packet.type === "TELEMETRY")
    .map((packet: Extract<DataPacket, { type: "TELEMETRY" }>): number => packet.payload.lat);
  assert.deepEqual(values, [3, 4]);
  assert.equal(f.station.droppedTelemetry, 3);
});

test("persistence failure prevents session promotion", async (t: test.TestContext): Promise<void> => {
  let allowed: boolean = false;
  const f: WorkerFixture = await fixture(1, 1, 1024, (): boolean => allowed);
  t.after(f.close);
  f.handshake(1, 0);
  await until((): boolean => f.drones.get(1)!.activeEpoch === 0);
  await delay(50);
  assert.equal(f.epochs.size, 0);
  assert.equal(f.received.length, 0);
  await assert.rejects(f.station.sendCommand(1, command, 0), /session/);
  allowed = true;
  const heartbeat: Buffer | null = f.drones.get(1)!.sealData({ type: "HEARTBEAT", timeMs: 1, payload: { state: 0 } });
  assert.ok(heartbeat);
  f.send(heartbeat);
  await until((): boolean => f.epochs.get(1) === 0);
  await f.station.sendCommand(1, command, 1);
});

test("benchmark: 100 drones at 10 Hz", { timeout: 20_000 }, async (t: test.TestContext): Promise<void> => {
  const f: WorkerFixture = await fixture(100, 4, 1024);
  t.after(f.close);
  for (let id: number = 1; id <= 100; id++) f.handshake(id, 0);
  await until((): boolean => f.epochs.size === 100, 10_000);
  const sent: Map<string, number> = new Map<string, number>();
  const endToEnd: number[] = [];
  f.station.on("packet", (packet: DataPacket): void => {
    if (packet.type !== "TELEMETRY") return;
    const start: number | undefined = sent.get(`${packet.senderId}:${packet.timeMs}`);
    if (start !== undefined) endToEnd.push(performance.now() - start);
  });
  for (let tick: number = 0; tick < 10; tick++) {
    const start: number = performance.now();
    for (const [id, drone] of f.drones) {
      const bytes: Buffer | null = drone.sealData({ type: "TELEMETRY", timeMs: tick * 100, payload: telemetry });
      assert.ok(bytes);
      sent.set(`${id}:${tick * 100}`, performance.now());
      f.send(bytes);
    }
    await delay(Math.max(0, 100 - (performance.now() - start)));
  }
  await until((): boolean => endToEnd.length >= 1000, 5_000);
  const sorted: number[] = endToEnd.sort((a: number, b: number): number => a - b);
  assert.ok(sorted.length);
  const p99: number = sorted[Math.ceil(sorted.length * 0.99) - 1]!;
  t.diagnostic(`100 drones at 10 Hz: end-to-end p99=${p99.toFixed(2)} ms, queue drops=${f.station.droppedTelemetry}, received=${sorted.length}`);
});
