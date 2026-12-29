import { parentPort, workerData } from "node:worker_threads";
import { HandshakeCoordinator, type HandshakeResult } from "../crypto/handshake.ts";
import { PACKET_OFFSETS, PACKET_SIZE } from "../protocol/layout.ts";
import { PACKET_TYPES, type DataPacket } from "../protocol/packet.ts";
import type { FromWorker, ToWorker, WorkerConfig, WorkerOutput } from "./messages.ts";

const port = parentPort;
if (!port) throw new Error("worker must run in a worker thread");
const config = workerData as WorkerConfig;
const peers = new Map<number, HandshakeCoordinator>();
let now = 0;

const transferable = (bytes: Uint8Array): ArrayBuffer => {
  return Uint8Array.from(bytes).buffer;
};

for (const peer of config.peers) {
  peers.set(peer.id, new HandshakeCoordinator({
    role: "responder",
    localId: config.stationId,
    peerId: peer.id,
    localStatic: config.privateKey,
    remoteStatic: peer.publicKey,
    lastConfirmedEpoch: peer.lastConfirmedEpoch,
    now: (): number => now,
    persistConfirmedEpoch(epoch: number): void {
      const result: SharedArrayBuffer = new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT);
      const state: Int32Array<SharedArrayBuffer> = new Int32Array(result);
      const message: FromWorker = { type: "persist", droneId: peer.id, epoch, result };
      port!.postMessage(message);
      Atomics.wait(state, 0, 0, 10_000);
      if (Atomics.load(state, 0) !== 1) throw new Error("epoch persistence failed");
    },
  }));
}

port.on("message", (message: ToWorker): void => {
  if (message.type !== "batch") return;
  const outputs: WorkerOutput[] = [];
  const transfers: ArrayBuffer[] = [];
  now = message.now;
  for (const item of message.items) {
    if (item.type === "heartbeat") {
      try {
        const sealed: Buffer | null | undefined = peers.get(item.droneId)?.sealData({ type: "HEARTBEAT", timeMs: item.timeMs, payload: { state: 0 } });
        if (sealed) {
          const bytes: ArrayBuffer = transferable(sealed);
          transfers.push(bytes);
          outputs.push({ type: "heartbeat", droneId: item.droneId, bytes });
        }
      } catch {
        // A heartbeat that cannot be sealed counts as a missed one; the drone then rekeys.
      }
      continue;
    }
    if (item.type === "command") {
      try {
        const peer: HandshakeCoordinator | undefined = peers.get(item.droneId);
        const sealed: Buffer | null | undefined = peer?.sealData({ type: "COMMAND", timeMs: item.timeMs, payload: item.command });
        if (!sealed) throw new Error("no established session");
        const bytes: ArrayBuffer = transferable(sealed);
        transfers.push(bytes);
        outputs.push({ type: "command", id: item.id, droneId: item.droneId, bytes });
      } catch (error: unknown) {
        outputs.push({ type: "command", id: item.id, droneId: item.droneId,
          error: error instanceof Error ? error.message : "command failed" });
      }
      continue;
    }

    const bytes: Buffer = Buffer.from(item.bytes);
    if (bytes.length !== PACKET_SIZE) continue;
    const peer: HandshakeCoordinator | undefined = peers.get(bytes.readUInt16BE(PACKET_OFFSETS.senderId));
    if (!peer) continue;
    if ((bytes[0]! & 0x0f) === PACKET_TYPES.HELLO) {
      const reply: HandshakeResult | null = peer.acceptHandshake(bytes);
      if (reply?.type === "helloAck") {
        for (const packet of reply.packets) {
          const copy: ArrayBuffer = transferable(packet);
          transfers.push(copy);
          outputs.push({ type: "send", bytes: copy, endpoint: item.endpoint });
        }
      }
    } else {
      const packet: DataPacket | null = peer.openData(bytes);
      if (packet) outputs.push({ type: "packet", packet, endpoint: item.endpoint, receivedAt: item.receivedAt });
    }
  }
  const reply: FromWorker = { type: "batch", items: outputs };
  port.postMessage(reply, transfers);
});
