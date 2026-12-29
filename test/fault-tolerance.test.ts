import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject, type KeyPairKeyObjectResult } from "node:crypto";
import { createSocket, type RemoteInfo, type Socket } from "node:dgram";
import type { Worker } from "node:worker_threads";
import { setTimeout as delay } from "node:timers/promises";
import { test, type TestContext } from "node:test";
import { Station } from "../src/c2/station.ts";
import { DroneLink, HandshakeCoordinator, type FailsafeAction, type HandshakeResult } from "../src/crypto/handshake.ts";
import { PACKET_TYPES, type Command, type DataPacket } from "../src/protocol/packet.ts";
import type { Endpoint } from "../src/workers/messages.ts";

const command: Command = { cmdId: 9, opcode: 1, param: 0, lat: 0, lon: 0, altM: 0, ttlMs: 10_000 };

interface PairFixture {
  clock: { now: number };
  drone: DroneLink;
  responder: HandshakeCoordinator;
  sent: Buffer[];
  actions: Array<[number, FailsafeAction]>;
  executed: number[];
  connect: () => void;
  run: (until: number) => void;
}

interface SwarmDrone {
  id: number;
  socket: Socket;
  link: DroneLink;
  state: { silent: boolean; mute: boolean };
  received: DataPacket[];
  executed: number[];
  actions: FailsafeAction[];
  coordinator: HandshakeCoordinator;
}

interface SwarmFixture {
  clock: { now: number };
  station: Station;
  shards: Internals["shards"];
  drones: SwarmDrone[];
  epochs: Map<number, number>;
  heartbeats: number[];
  stats: { dropped: number };
  run: (ms: number) => Promise<void>;
  until: (predicate: () => boolean, limit?: number) => Promise<void>;
  connected: () => boolean;
}

/** Seeded PRNG (mulberry32), so loss and jitter repeat between runs. */
const seeded = (seed: number): () => number => {
  return (): number => {
    let t: number = (seed = (seed + 0x6d2b79f5) | 0);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

const coordinators = (id: number): { drone: KeyPairKeyObjectResult; station: KeyPairKeyObjectResult; initiator: HandshakeCoordinator; responder: HandshakeCoordinator; } => {
  const drone: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const station: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  return {
    drone, station,
    initiator: new HandshakeCoordinator({
      role: "initiator", localId: id, peerId: 0, localStatic: drone.privateKey, remoteStatic: station.publicKey,
      lastConfirmedEpoch: -1, persistConfirmedEpoch: (): void => {},
    }),
    responder: new HandshakeCoordinator({
      role: "responder", localId: 0, peerId: id, localStatic: station.privateKey, remoteStatic: drone.publicKey,
      lastConfirmedEpoch: -1, persistConfirmedEpoch: (): void => {},
    }),
  };
};

/** A drone and an in-memory station peer on a fake clock. */
const pair = (spoofed: () => boolean = (): boolean => false): PairFixture => {
  const clock: { now: number; } = { now: 0 };
  const { initiator, responder }: { drone: KeyPairKeyObjectResult; station: KeyPairKeyObjectResult; initiator: HandshakeCoordinator; responder: HandshakeCoordinator; } = coordinators(1);
  const sent: Buffer[] = [];
  const actions: Array<[number, FailsafeAction]> = [];
  const executed: number[] = [];
  const drone: DroneLink = new DroneLink({
    coordinator: initiator, send: (bytes: Buffer): number => sent.push(bytes), now: (): number => clock.now, random: (): number => 0.5,
    execute: (value: Command): number => { executed.push(value.cmdId); return 0; },
    failsafe: (action: FailsafeAction): number => actions.push([clock.now, action]), gpsSpoofed: spoofed,
    config: { rtlDelayMs: 5_000 },
  });
  const connect = (): void => {
    while (!sent.length) { clock.now += 50; drone.tick(); }
    for (const fragment of sent.splice(0)) {
      const reply: HandshakeResult | null = responder.acceptHandshake(fragment);
      if (reply?.type === "helloAck") reply.packets.forEach((bytes: Buffer): void => drone.receive(bytes));
    }
    for (const bytes of sent.splice(0)) responder.openData(bytes);
  };
  const run = (until: number): void => {
    while (clock.now < until) { clock.now += 100; drone.tick(); }
  };
  return { clock, drone, responder, sent, actions, executed, connect, run };
};

test("silent station: degraded at 3 s, lost at 10 s, HOLD then RTL after the delay", (): void => {
  const p: PairFixture = pair();
  p.connect();
  const start: number = p.clock.now;
  p.run(start + 2_900);
  assert.equal(p.drone.state, "UP");
  p.run(start + 3_000);
  assert.equal(p.drone.state, "DEGRADED");
  p.run(start + 9_900);
  assert.deepEqual(p.actions, []);
  p.run(start + 30_000);
  assert.equal(p.drone.state, "LOST");
  assert.deepEqual(p.actions, [[start + 10_000, "HOLD"], [start + 15_000, "RTL"]]);
});

test("spoofed GPS never leads to RTL, also when detected during RTL", (): void => {
  let spoofed: boolean = true;
  const early: PairFixture = pair((): boolean => spoofed);
  early.run(30_000);
  assert.deepEqual(early.actions.map(([, action]: [number, FailsafeAction]): FailsafeAction => action), ["HOLD", "LAND"]);
  spoofed = false;
  const late: PairFixture = pair((): boolean => spoofed);
  late.run(20_000);
  spoofed = true;
  late.run(21_000);
  assert.deepEqual(late.actions.map(([, action]: [number, FailsafeAction]): FailsafeAction => action), ["HOLD", "RTL", "LAND"]);
});

test("drone executes a cmdId once and acknowledges every copy", (): void => {
  const p: PairFixture = pair();
  p.connect();
  for (let i: number = 0; i < 3; i++) {
    p.drone.receive(p.responder.sealData({ type: "COMMAND", timeMs: i, payload: command })!);
  }
  assert.deepEqual(p.executed, [9]);
  const acks: Extract<DataPacket, { type: "ACK" }>[] = p.sent
    .map((bytes: Buffer): DataPacket | null => p.responder.openData(bytes))
    .filter((packet: DataPacket | null): packet is Extract<DataPacket, { type: "ACK" }> => packet?.type === "ACK");
  assert.equal(acks.length, 3);
});

test("handshake retries back off with injected jitter", (): void => {
  const attempts = (random: number): number[] => {
    let now: number = 0;
    const times: number[] = [];
    const drone: DroneLink = new DroneLink({
      coordinator: coordinators(1).initiator, now: (): number => now, random: (): number => random,
      send: (): void => { if (times.at(-1) !== now) times.push(now); }, execute: (): number => 0, failsafe: (): void => {},
    });
    for (; now <= 20_000; now += 50) drone.tick();
    return times;
  };
  assert.deepEqual(attempts(0), [0, 250, 750, 1750, 3750, 6250, 8750, 11250, 13750, 16250, 18750]);
  assert.equal(attempts(0.8)[0], 400);
});

interface Internals {
  shards: Array<{ worker: Worker; queue: unknown[]; inFlight: unknown; scheduled: boolean }>;
}

/** Station plus simulated drones over UDP, all on one fake clock. */
const swarm = async (t: TestContext, count: number, loss: number = 0): Promise<SwarmFixture> => {
  const clock: { now: number; } = { now: 0 };
  let traffic: number = 0;
  const stationKey: KeyPairKeyObjectResult = generateKeyPairSync("x25519");
  const keys: KeyPairKeyObjectResult[] = Array.from({ length: count }, (): KeyPairKeyObjectResult => generateKeyPairSync("x25519"));
  const epochs: Map<number, number> = new Map<number, number>();
  const station: Station = new Station({
    workers: 2, privateKey: stationKey.privateKey, now: (): number => clock.now, autoTick: false,
    peers: keys.map((key: KeyPairKeyObjectResult, index: number): { id: number; publicKey: KeyObject; } => ({ id: index + 1, publicKey: key.publicKey })),
    loadEpoch: (id: number): number => epochs.get(id) ?? -1,
    persistEpoch: (id: number, epoch: number): void => { epochs.set(id, epoch); },
  });
  await station.listen();
  const port: number = station.address().port;
  const stats: { dropped: number; } = { dropped: 0 };
  // One stream per drone and direction: socket interleaving between them cannot change what is lost.
  const lossy = (seed: number): () => boolean => {
    const random: () => number = seeded(seed);
    return (): boolean => {
      const lost: boolean = random() < loss;
      if (lost) stats.dropped++;
      return lost;
    };
  };
  const route: (data: Uint8Array, endpoint: Endpoint | RemoteInfo) => void = station.route.bind(station);
  station.route = (bytes: Uint8Array<ArrayBufferLike>, endpoint: Endpoint | RemoteInfo): void => { traffic++; route(bytes, endpoint); };
  const drones: SwarmDrone[] = await Promise.all(keys.map(async (key: KeyPairKeyObjectResult, index: number): Promise<SwarmDrone> => {
    const id: number = index + 1;
    const loseUp: () => boolean = lossy(2 * id);
    const loseDown: () => boolean = lossy(2 * id + 1);
    const socket: Socket = createSocket("udp4");
    await new Promise<void>((resolve: () => void): Socket => socket.bind(0, "127.0.0.1", resolve));
    const state: { silent: boolean; mute: boolean; } = { silent: false, mute: false };
    const received: DataPacket[] = [];
    const executed: number[] = [];
    const actions: FailsafeAction[] = [];
    const coordinator: HandshakeCoordinator = new HandshakeCoordinator({
      role: "initiator", localId: id, peerId: 0, localStatic: key.privateKey, remoteStatic: stationKey.publicKey,
      lastConfirmedEpoch: -1, persistConfirmedEpoch: (): void => {},
    });
    // Records what arrives: the link opens each datagram exactly once.
    const open: (input: Uint8Array) => DataPacket | null = coordinator.openData.bind(coordinator);
    coordinator.openData = (bytes: Uint8Array<ArrayBufferLike>): DataPacket | null => {
      const packet: DataPacket | null = open(bytes);
      if (packet) received.push(packet);
      return packet;
    };
    const link: DroneLink = new DroneLink({
      coordinator, now: (): number => clock.now, random: seeded(100 + id),
      send: (bytes: Buffer): void => {
        // `mute` drops data but lets handshakes through.
        const data: boolean = (bytes[0]! & 0x0f) !== PACKET_TYPES.HELLO;
        if (!state.silent && !(state.mute && data) && !loseUp()) socket.send(bytes, port, "127.0.0.1");
      },
      execute: (value: Command): number => { executed.push(value.cmdId); return 0; },
      failsafe: (action: FailsafeAction): number => actions.push(action),
    });
    socket.on("message", (bytes: Buffer): void => {
      traffic++;
      if (!state.silent && !loseDown()) link.receive(bytes);
    });
    return { id, socket, link, state, received, executed, actions, coordinator };
  }));
  const heartbeats: number[] = [];
  station.on("packet", (packet: DataPacket): void => { if (packet.type === "HEARTBEAT") heartbeats.push(packet.senderId); });
  const { shards }: Internals = station as unknown as Internals;
  const step = async (): Promise<void> => {
    clock.now += 100;
    drones.forEach((drone: SwarmDrone): void => drone.link.tick());
    station.tick();
    let seen: number;
    do {
      seen = traffic;
      await delay(3);
    } while (seen !== traffic || shards.some((shard: { worker: Worker; queue: unknown[]; inFlight: unknown; scheduled: boolean; }): {} => shard.scheduled || shard.inFlight || shard.queue.length));
  };
  const run = async (ms: number): Promise<void> => {
    for (const end: number = clock.now + ms; clock.now < end;) await step();
  };
  const until = async (predicate: () => boolean, limit: number = 30_000): Promise<void> => {
    for (const end: number = clock.now + limit; !predicate();) {
      assert.ok(clock.now < end, "simulated time limit reached");
      await step();
    }
  };
  t.after(async (): Promise<void> => {
    await station.close();
    await Promise.all(drones.map((drone: SwarmDrone): Promise<void> => new Promise<void>((resolve: () => void): Socket => drone.socket.close((): void => resolve()))));
  });
  const connected = (): boolean => drones.every((drone: SwarmDrone): boolean => station.linkState(drone.id) === "UP");
  return { clock, station, shards, drones, epochs, heartbeats, stats, run, until, connected };
};

test("heartbeats run at 1 Hz both ways; a silent drone degrades at 3 s and is lost at 10 s", async (t: test.TestContext): Promise<void> => {
  const f: SwarmFixture = await swarm(t, 1);
  const drone: SwarmDrone = f.drones[0]!;
  await f.until(f.connected);
  const before: number[] = [f.heartbeats.length, drone.received.length];
  await f.run(10_000);
  for (const count of [f.heartbeats.length - before[0]!, drone.received.length - before[1]!]) {
    assert.ok(count >= 9 && count <= 11, `${count} heartbeats in 10 s`);
  }
  const changes: Array<[string, number]> = [];
  let heard: number = 0;
  f.station.on("packet", (): void => { heard = f.clock.now; });
  await f.until((): boolean => heard > 0);
  drone.state.silent = true;
  f.station.on("linkState", (_id: number, state: string): number => changes.push([state, f.clock.now - heard]));
  await f.run(12_000);
  assert.deepEqual(changes, [["DEGRADED", 3_000], ["LOST", 10_000]]);
  assert.deepEqual(drone.actions, ["HOLD"]);
  drone.state.silent = false;
  await f.until(f.connected);
});

test("retries double from 200 ms up to 5 attempts, expire by ttlMs, and report failure", async (t: test.TestContext): Promise<void> => {
  const f: SwarmFixture = await swarm(t, 1);
  const drone: SwarmDrone = f.drones[0]!;
  await f.until(f.connected);
  drone.state.mute = true;
  const failures: unknown[][] = [];
  f.station.on("commandFailed", (...args: unknown[]): number => failures.push(args));
  const fail = async (value: Command, reason: RegExp): Promise<{ elapsed: number; copies: DataPacket[] }> => {
    const start: number = f.clock.now;
    const from: number = drone.received.length;
    let elapsed: number | undefined;
    const rejected: Promise<void> = assert.rejects(f.station.sendCommand(1, value, 0), reason)
      .then((): void => { elapsed = f.clock.now - start; });
    await assert.rejects(f.station.sendCommand(1, value, 0), /duplicate/);
    await f.until((): boolean => elapsed !== undefined);
    await rejected;
    return { elapsed: elapsed!, copies: drone.received.slice(from).filter((packet: DataPacket): boolean => packet.type === "COMMAND") };
  };
  const exhausted: { elapsed: number; copies: DataPacket[]; } = await fail(command, /after 5 attempts/);
  assert.equal(exhausted.elapsed, 6_200);
  assert.deepEqual(exhausted.copies.map((packet: DataPacket): number => packet.timeMs), [0, 200, 600, 1400, 3000]);
  assert.equal(new Set(exhausted.copies.map((packet: DataPacket): number => packet.seq)).size, 5);
  assert.ok(exhausted.copies.every((packet: DataPacket): boolean => packet.type === "COMMAND" && packet.payload.cmdId === 9));
  const expired: { elapsed: number; copies: DataPacket[]; } = await fail({ ...command, cmdId: 10, ttlMs: 1_000 }, /expired/);
  assert.equal(expired.elapsed, 1_000);
  assert.equal(expired.copies.length, 3);
  assert.deepEqual(failures.map(([id, cmdId]: unknown[]): unknown[] => [id, cmdId]), [[1, 9], [1, 10]]);
});

test("20% packet loss: links recover and every command executes exactly once", async (t: test.TestContext): Promise<void> => {
  const f: SwarmFixture = await swarm(t, 3, 0.2);
  await f.until(f.connected);
  const lost: number[] = [];
  f.station.on("linkState", (id: number, state: string): void => { if (state === "LOST") lost.push(id); });
  for (let cmdId: number = 1; cmdId <= 5; cmdId++) {
    let done: number = 0;
    const results: Promise<void>[] = f.drones.map((drone: SwarmDrone): Promise<void> =>
      f.station.sendCommand(drone.id, { ...command, cmdId }, 0).then((): void => { done++; }));
    const all: Promise<void[]> = Promise.all(results);
    all.catch((): void => {});
    await f.until((): boolean => done === 3, 7_000);
    await all;
    await f.run(2_000);
  }
  await f.run(20_000);
  for (const drone of f.drones) {
    assert.deepEqual(drone.executed, [1, 2, 3, 4, 5]);
    assert.deepEqual(drone.actions, []);
  }
  assert.deepEqual(lost, []);
  assert.ok(f.stats.dropped > 20, `only ${f.stats.dropped} datagrams dropped`);
});

test("a killed worker is respawned and only its shard rekeys", async (t: test.TestContext): Promise<void> => {
  const f: SwarmFixture = await swarm(t, 3);
  await f.until(f.connected);
  const rekeyed: number[][] = [];
  const exits: number[] = [];
  f.station.on("handshakeRequired", (ids: number[]): number => rekeyed.push(ids));
  f.station.on("workerExit", (index: number): number => exits.push(index));
  const before: Map<number, number> = new Map(f.epochs);
  // Drone ids 1 and 3 belong to worker 1.
  const old: Worker = f.shards[1]!.worker;
  const failed: Promise<void> = assert.rejects(f.station.sendCommand(1, command, 0), /exited/);
  await old.terminate();
  await failed;
  assert.deepEqual(exits, [1]);
  assert.deepEqual(rekeyed, [[1, 3]]);
  assert.notEqual(f.shards[1]!.worker, old);
  await f.until((): boolean => f.epochs.get(1)! > before.get(1)! && f.epochs.get(3)! > before.get(3)!, 9_000);
  assert.equal(f.epochs.get(2), before.get(2));
  let done: boolean = false;
  const sent: Promise<void> = f.station.sendCommand(1, { ...command, cmdId: 11 }, 0).then((): void => { done = true; });
  await f.until((): boolean => done);
  await sent;
  assert.ok(f.drones.every((drone: SwarmDrone): boolean => drone.actions.length === 0));
});
