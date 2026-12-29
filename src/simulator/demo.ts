import { createSocket, type Socket } from "node:dgram";
import { closeSync, fsyncSync, mkdtempSync, openSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { Station } from "../c2/station.ts";
import { DroneLink, HandshakeCoordinator, type FailsafeAction } from "../crypto/handshake.ts";
import { generateX25519KeyPair } from "../crypto/keys.ts";
import type { Command, DataPacket, Telemetry } from "../protocol/packet.ts";
import { LINK_CONFIG } from "../workers/messages.ts";

const DRONE_COUNT: number = 3;
const LOOPBACK: string = "127.0.0.1";
const TELEMETRY: Telemetry = {
  lat: 0, lon: 0, altM: 0, vNorth: 0, vEast: 0, vDown: 0, battery: 100,
};

/** Run a short, local-only simulation with new keys for this run. */
export const runDemo = async (): Promise<void> => {
  const directory: string = mkdtempSync(join(tmpdir(), "cc-drone-demo-"));
  const createdFiles: Set<string> = new Set<string>();
  const sockets: Socket[] = [];
  const timers: NodeJS.Timeout[] = [];
  let station: Station | undefined;
  let failure: Error | undefined;
  const fail = (error: Error): void => { failure ??= error; };
  const epochPath = (side: string, id: number): string => join(directory, `${side}-${id}.epoch`);
  const saveEpoch = (path: string, epoch: number): void => {
    try {
      const file: number = openSync(path, "w", 0o600);
      createdFiles.add(path);
      try {
        writeFileSync(file, String(epoch));
        fsyncSync(file);
      } finally {
        closeSync(file);
      }
    } catch (error: unknown) {
      fail(error instanceof Error ? error : new Error(String(error)));
      throw error;
    }
  };
  const loadEpoch = (path: string): number => {
    const stored: string = readFileSync(path, "utf8");
    if (!/^(?:-1|[0-9]+)$/.test(stored)) throw new Error("invalid stored epoch");
    const epoch: number = Number(stored);
    if (!Number.isInteger(epoch) || epoch < -1 || epoch > 0xffff) throw new Error("invalid stored epoch");
    return epoch;
  };

  try {
    for (let id: number = 1; id <= DRONE_COUNT; id++) {
      saveEpoch(epochPath("station", id), -1);
      saveEpoch(epochPath("drone", id), -1);
    }

    const stationKey: ReturnType<typeof generateX25519KeyPair> = generateX25519KeyPair();
    const droneKeys: Array<ReturnType<typeof generateX25519KeyPair>> = Array.from(
      { length: DRONE_COUNT }, (): ReturnType<typeof generateX25519KeyPair> => generateX25519KeyPair(),
    );
    station = new Station({
      workers: 2,
      privateKey: stationKey.privateKey,
      peers: droneKeys.map((key: ReturnType<typeof generateX25519KeyPair>, index: number): {
        id: number; publicKey: typeof key.publicKey;
      } => ({ id: index + 1, publicKey: key.publicKey })),
      loadEpoch: (id: number): number => loadEpoch(epochPath("station", id)),
      persistEpoch: (id: number, epoch: number): void => saveEpoch(epochPath("station", id), epoch),
    });
    station.on("socketError", fail);
    station.on("workerError", (_index: number, error: Error): void => fail(error));
    const received: Set<number> = new Set<number>();
    station.on("packet", (packet: DataPacket): void => {
      if (packet.type === "TELEMETRY" && !received.has(packet.senderId)) {
        received.add(packet.senderId);
        console.log(`Telemetry received from drone ${packet.senderId}`);
      }
    });
    await station.listen();
    const port: number = station.address().port;
    const started: number = performance.now();

    for (const [index, keys] of droneKeys.entries()) {
      const id: number = index + 1;
      const socket: Socket = createSocket("udp4");
      await new Promise<void>((resolve: () => void, reject: (error: Error) => void): void => {
        socket.once("error", reject);
        socket.bind(0, LOOPBACK, (): void => {
          socket.off("error", reject);
          socket.on("error", fail);
          sockets.push(socket);
          resolve();
        });
      });
      const coordinator: HandshakeCoordinator = new HandshakeCoordinator({
        role: "initiator",
        localId: id,
        peerId: 0,
        localStatic: keys.privateKey,
        remoteStatic: stationKey.publicKey,
        lastConfirmedEpoch: loadEpoch(epochPath("drone", id)),
        persistConfirmedEpoch: (epoch: number): void => saveEpoch(epochPath("drone", id), epoch),
      });
      const link: DroneLink = new DroneLink({
        coordinator,
        send: (bytes: Buffer): void => {
          socket.send(bytes, port, LOOPBACK, (error: Error | null): void => { if (error) fail(error); });
        },
        execute: (command: Command): number => {
          if (command.opcode !== 1) return 1;
          console.log(`Drone ${id} entered HOLD`);
          return 0;
        },
        failsafe: (action: FailsafeAction): void => fail(new Error(`drone ${id} failsafe: ${action}`)),
      });
      socket.on("message", (bytes: Buffer): void => link.receive(bytes));
      timers.push(setInterval((): void => link.tick(), LINK_CONFIG.tickMs));
      timers.push(setInterval((): void => {
        const packet: Buffer | null = coordinator.sealData({
          type: "TELEMETRY",
          timeMs: Math.floor(performance.now() - started) >>> 0,
          payload: TELEMETRY,
        });
        if (packet) socket.send(packet, port, LOOPBACK, (error: Error | null): void => { if (error) fail(error); });
      }, 100));
    }

    const deadline: number = performance.now() + 10_000;
    while (received.size < DRONE_COUNT) {
      if (failure) throw failure;
      if (performance.now() >= deadline) throw new Error("timed out waiting for drone telemetry");
      await delay(50);
    }
    await station.sendCommand(1, { cmdId: 1, opcode: 1, param: 0, lat: 0, lon: 0, altM: 0, ttlMs: 2_000 }, 0);
    if (failure) throw failure;
    console.log("Command acknowledged by drone 1");
    console.log("Simulation complete");
  } finally {
    timers.forEach((timer: NodeJS.Timeout): void => clearInterval(timer));
    try {
      await Promise.all(sockets.map((socket: Socket): Promise<void> =>
        new Promise<void>((resolve: () => void): void => { socket.close((): void => resolve()); })));
    } finally {
      try {
        if (station) await station.close();
      } finally {
        for (const path of createdFiles) unlinkSync(path);
        rmdirSync(directory);
      }
    }
  }
};
