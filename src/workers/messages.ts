import type { KeyObject } from "node:crypto";
import type { Command, DataPacket } from "../protocol/packet.ts";

/** Fault-tolerance timing, shared by the station and the drones. */
export const LINK_CONFIG = {
  heartbeatMs: 1_000,
  degradedMs: 3_000,
  lostMs: 10_000,
  commandRetryMs: 200,
  commandMaxAttempts: 5,
  rtlDelayMs: 30_000,
  handshakeBackoffMs: 500,
  handshakeBackoffMaxMs: 5_000,
  respawnBackoffMs: 200,
  respawnBackoffMaxMs: 5_000,
  tickMs: 50,
};

export type LinkConfig = typeof LINK_CONFIG;
export type LinkState = "UP" | "DEGRADED" | "LOST";

export const linkStateFor = (silentMs: number, config: LinkConfig): LinkState => {
  return silentMs >= config.lostMs ? "LOST" : silentMs >= config.degradedMs ? "DEGRADED" : "UP";
};

export interface Endpoint {
  address: string;
  port: number;
}

export interface PeerConfig {
  id: number;
  publicKey: KeyObject;
  lastConfirmedEpoch: number;
}

export interface WorkerConfig {
  stationId: number;
  privateKey: KeyObject;
  peers: PeerConfig[];
}

export type WorkerInput =
  | { type: "datagram"; bytes: ArrayBuffer; endpoint: Endpoint; receivedAt: number }
  | { type: "command"; id: number; droneId: number; command: Command; timeMs: number }
  | { type: "heartbeat"; droneId: number; timeMs: number };

/** `now` is the station clock, so workers need no clock of their own. */
export type ToWorker = { type: "batch"; now: number; items: WorkerInput[] };

export type WorkerOutput =
  | { type: "send"; bytes: ArrayBuffer; endpoint: Endpoint }
  | { type: "packet"; packet: DataPacket; endpoint: Endpoint; receivedAt: number }
  | { type: "command"; id: number; bytes?: ArrayBuffer; droneId: number; error?: string }
  | { type: "heartbeat"; droneId: number; bytes: ArrayBuffer };

export type FromWorker =
  | { type: "persist"; droneId: number; epoch: number; result: SharedArrayBuffer }
  | { type: "batch"; items: WorkerOutput[] };
