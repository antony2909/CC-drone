import { EventEmitter } from "node:events";
import { createSocket, type RemoteInfo, type Socket } from "node:dgram";
import type { KeyObject } from "node:crypto";
import { Worker } from "node:worker_threads";
import { PACKET_OFFSETS, PACKET_SIZE } from "../protocol/layout.ts";
import { PACKET_TYPES } from "../protocol/packet.ts";
import type { Command, DataPacket } from "../protocol/packet.ts";
import { LINK_CONFIG, linkStateFor, type LinkConfig, type LinkState } from "../workers/messages.ts";
import type { Endpoint, FromWorker, PeerConfig, ToWorker, WorkerConfig, WorkerInput } from "../workers/messages.ts";

export interface StationOptions {
  workers: number;
  privateKey: KeyObject;
  peers: Array<{ id: number; publicKey: KeyObject }>;
  /** Both functions must synchronously use durable storage; persistence must throw on failure. */
  loadEpoch: (droneId: number) => number;
  persistEpoch: (droneId: number, epoch: number) => void;
  telemetryQueueLimit?: number;
  pendingCommandLimit?: number;
  stationId?: number;
  config?: Partial<LinkConfig>;
  /** Monotonic milliseconds. */
  now?: () => number;
  /** Set false to drive timers only through `tick()`. */
  autoTick?: boolean;
}

interface Shard {
  worker: Worker;
  queue: WorkerInput[];
  inFlight: WorkerInput[] | null;
  scheduled: boolean;
  active: boolean;
  telemetryCount: number;
}

interface PendingCommand {
  droneId: number;
  command: Command;
  timeMs: number;
  createdAt: number;
  attempts: number;
  nextAt: number;
  resolve: () => void;
  reject: (error: Error) => void;
}

interface Link {
  heardAt: number;
  state: LinkState;
  epoch: number;
  epochStartedAt: number;
  nextHeartbeatAt: number;
}

export class Station extends EventEmitter {
  private readonly options: StationOptions;
  private readonly socket: Socket;
  private readonly shards: Shard[] = [];
  private readonly endpoints = new Map<number, Endpoint>();
  private readonly commands = new Map<number, PendingCommand>();
  private readonly links = new Map<number, Link>();
  private readonly respawns: Array<{ failures: number; lastAt: number; at?: number }> = [];
  private readonly config: LinkConfig;
  private readonly now: () => number;
  private timer?: NodeJS.Timeout;
  private nextCommand = 0;
  private closed = false;
  private started = false;
  private readonly queueLimit: number;
  private readonly commandLimit: number;
  droppedTelemetry = 0;

  constructor(options: StationOptions) {
    super();
    if (!Number.isInteger(options.workers) || options.workers < 1) throw new RangeError("workers must be positive");
    this.queueLimit = options.telemetryQueueLimit ?? 1024;
    if (!Number.isInteger(this.queueLimit) || this.queueLimit < 0) throw new RangeError("invalid telemetry queue limit");
    this.commandLimit = options.pendingCommandLimit ?? 1024;
    if (!Number.isInteger(this.commandLimit) || this.commandLimit < 1) throw new RangeError("invalid pending command limit");
    const stationId: number = options.stationId ?? 0;
    if (!Number.isInteger(stationId) || stationId < 0 || stationId > 0xffff) throw new RangeError("invalid station id");
    const ids: Set<number> = new Set<number>();
    for (const peer of options.peers) {
      if (!Number.isInteger(peer.id) || peer.id <= 0 || peer.id > 0xffff || peer.id === stationId || ids.has(peer.id)) {
        throw new RangeError("invalid or duplicate drone id");
      }
      ids.add(peer.id);
    }
    this.options = options;
    this.config = { ...LINK_CONFIG, ...options.config };
    this.now = options.now ?? ((): number => performance.now());
    this.socket = createSocket("udp4");
    this.socket.on("message", (data: Buffer, remote: RemoteInfo): void => this.route(data, remote));
    this.socket.on("error", (error: Error): boolean => this.emit("socketError", error));
    for (let i: number = 0; i < options.workers; i++) {
      this.shards.push(this.createShard(i));
      this.respawns.push({ failures: 0, lastAt: -Infinity });
    }
  }

  private createShard = (index: number): Shard => {
    const peers: PeerConfig[] = this.options.peers
      .filter((peer: StationOptions["peers"][number]): boolean => peer.id % this.options.workers === index)
      .map((peer: StationOptions["peers"][number]): PeerConfig => ({
        ...peer, lastConfirmedEpoch: this.options.loadEpoch(peer.id),
      }));
    const config: WorkerConfig = { stationId: this.options.stationId ?? 0, privateKey: this.options.privateKey, peers };
    const workerPath: string = import.meta.url.endsWith(".ts") ? "../workers/worker.ts" : "../workers/worker.js";
    const worker: Worker = new Worker(new URL(workerPath, import.meta.url), { workerData: config });
    const shard: Shard = { worker, queue: [], inFlight: null, scheduled: false, active: true, telemetryCount: 0 };
    worker.on("message", (message: FromWorker): void => this.handleMessage(index, shard, message));
    worker.on("error", (error: Error): boolean => this.emit("workerError", index, error));
    worker.on("exit", (code: number): void => {
      if (this.shards[index] !== shard || this.closed || !shard.active) return;
      this.retireShard(index, shard, new Error(`worker ${index} exited (${code})`));
      this.scheduleRespawn(index);
      this.emit("workerExit", index, code);
    });
    return shard;
  };

  listen = async (port: number = 0, address: string = "127.0.0.1"): Promise<void> => {
    if (this.closed || this.started) throw new Error("station is closed or already listening");
    this.started = true;
    await new Promise<void>((resolve: () => void, reject: (reason?: unknown) => void): void => {
      const onError = (error: Error): void => reject(error);
      this.socket.once("error", onError);
      this.socket.bind(port, address, (): void => {
        this.socket.off("error", onError);
        resolve();
      });
    });
    if ((this.options.autoTick ?? true) && !this.closed) {
      this.timer = setInterval((): void => this.tick(), this.config.tickMs);
    }
  };

  /** Run due respawns, link state changes, heartbeats and command retries. */
  tick = (): void => {
    if (this.closed) return;
    const now: number = this.now();
    this.respawns.forEach((respawn: { failures: number; lastAt: number; at?: number; }, index: number): void => {
      if (respawn.at !== undefined && now >= respawn.at) this.respawn(index);
    });
    for (const [droneId, link] of this.links) {
      this.setLinkState(droneId, link, linkStateFor(now - link.heardAt, this.config));
      const shard: Shard = this.shards[droneId % this.options.workers]!;
      if (now < link.nextHeartbeatAt || !shard.active || !this.endpoints.has(droneId)) continue;
      link.nextHeartbeatAt = now + this.config.heartbeatMs;
      shard.queue.push({ type: "heartbeat", droneId, timeMs: Math.floor(now - link.epochStartedAt) >>> 0 });
      this.schedule(shard);
    }
    for (const [id, pending] of this.commands) {
      if (now - pending.createdAt >= pending.command.ttlMs) {
        this.failCommand(id, new Error(`command expired after ${pending.command.ttlMs} ms without acknowledgement`));
      } else if (now >= pending.nextAt) {
        if (pending.attempts >= this.config.commandMaxAttempts) {
          this.failCommand(id, new Error(`no acknowledgement after ${pending.attempts} attempts`));
        } else {
          this.attempt(id, pending);
        }
      }
    }
  };

  linkState = (droneId: number): LinkState | undefined => { return this.links.get(droneId)?.state; };

  address = (): ReturnType<Socket["address"]> => { return this.socket.address(); };

  /** Route a UDP datagram; public for deterministic routing and overload tests. */
  route = (data: Uint8Array, endpoint: Endpoint | RemoteInfo): void => {
    if (this.closed || data.length !== PACKET_SIZE) return;
    const view: Buffer = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    const id: number = view.readUInt16BE(PACKET_OFFSETS.senderId);
    if (!this.options.peers.some((peer: { id: number; publicKey: KeyObject; }): boolean => peer.id === id)) return;
    const shard: Shard = this.shards[id % this.options.workers]!;
    if (!shard.active) return;
    const item: WorkerInput = { type: "datagram", bytes: Uint8Array.from(data).buffer,
      endpoint: { address: endpoint.address, port: endpoint.port }, receivedAt: performance.now() };
    const telemetry: boolean = (view[0]! & 0x0f) === PACKET_TYPES.TELEMETRY;
    if (telemetry) {
      if (shard.telemetryCount >= this.queueLimit) {
        this.droppedTelemetry++;
        if (shard.telemetryCount === 0) return;
        const oldest: number = shard.queue.findIndex((queued: WorkerInput): boolean =>
          queued.type === "datagram" && (new Uint8Array(queued.bytes)[0]! & 0x0f) === PACKET_TYPES.TELEMETRY);
        shard.queue.splice(oldest, 1);
        shard.telemetryCount--;
      }
      shard.telemetryCount++;
    }
    shard.queue.push(item);
    this.schedule(shard);
  };

  /**
   * Resolves on the drone ACK. Rejects, and emits `commandFailed`, on a refusal, ttlMs expiry,
   * exhausted retries, or loss of the worker.
   */
  sendCommand = (droneId: number, command: Command, timeMs: number): Promise<void> => {
    if (this.closed || !this.options.peers.some((peer: { id: number; publicKey: KeyObject; }): boolean => peer.id === droneId)) {
      return Promise.reject(new Error("station closed or unknown drone"));
    }
    if (this.commands.size >= this.commandLimit) {
      return Promise.reject(new Error("pending command limit reached"));
    }
    if (!this.shards[droneId % this.options.workers]!.active) return Promise.reject(new Error("worker unavailable"));
    for (const other of this.commands.values()) {
      if (other.droneId === droneId && other.command.cmdId === command.cmdId) {
        return Promise.reject(new Error("duplicate pending cmdId"));
      }
    }
    const id: number = this.nextCommand++;
    return new Promise<void>((resolve: () => void, reject: (reason?: unknown) => void): void => {
      const pending: PendingCommand = { droneId, command: { ...command }, timeMs,
        createdAt: this.now(), attempts: 0, nextAt: 0, resolve, reject };
      this.commands.set(id, pending);
      if (command.ttlMs === 0) this.failCommand(id, new Error("command expired (ttlMs is 0)"));
      else this.attempt(id, pending);
    });
  };

  private attempt = (id: number, pending: PendingCommand): void => {
    const now: number = this.now();
    pending.nextAt = now + this.config.commandRetryMs * 2 ** pending.attempts++;
    const shard: Shard = this.shards[pending.droneId % this.options.workers]!;
    if (!shard.active) return;
    shard.queue.push({ type: "command", id, droneId: pending.droneId, command: pending.command,
      timeMs: (pending.timeMs + Math.floor(now - pending.createdAt)) >>> 0 });
    this.schedule(shard);
  };

  private failCommand = (id: number, error: Error): void => {
    const pending: PendingCommand | undefined = this.commands.get(id);
    if (!pending) return;
    this.commands.delete(id);
    pending.reject(error);
    this.emit("commandFailed", pending.droneId, pending.command.cmdId, error.message);
  };

  private schedule = (shard: Shard): void => {
    if (shard.scheduled || shard.inFlight || !shard.queue.length || this.closed || !shard.active) return;
    shard.scheduled = true;
    setImmediate((): void => {
      shard.scheduled = false;
      if (this.closed || !shard.active || shard.inFlight || !shard.queue.length || !this.shards.includes(shard)) return;
      const items: WorkerInput[] = shard.queue.splice(0);
      shard.telemetryCount = 0;
      shard.inFlight = items;
      const transfers: ArrayBuffer[] = items.flatMap((item: WorkerInput): ArrayBuffer[] => item.type === "datagram" ? [item.bytes] : []);
      const message: ToWorker = { type: "batch", now: this.now(), items };
      shard.worker.postMessage(message, transfers);
    });
  };

  private handleMessage = (index: number, shard: Shard, message: FromWorker): void => {
    if (this.shards[index] !== shard || this.closed || !shard.active) return;
    if (message.type === "persist") {
      const state: Int32Array<SharedArrayBuffer> = new Int32Array(message.result);
      try {
        this.options.persistEpoch(message.droneId, message.epoch);
        Atomics.store(state, 0, 1);
      } catch {
        Atomics.store(state, 0, -1);
      }
      Atomics.notify(state, 0);
      return;
    }
    shard.inFlight = null;
    for (const item of message.items) {
      if (item.type === "packet") {
        this.endpoints.set(item.packet.senderId, item.endpoint);
        this.heard(item.packet);
        this.emit("packet", item.packet, performance.now() - item.receivedAt);
      } else if (item.type === "send") {
        this.transmit(item.bytes, item.endpoint);
      } else if (item.type === "heartbeat") {
        const endpoint: Endpoint | undefined = this.endpoints.get(item.droneId);
        if (endpoint) this.transmit(item.bytes, endpoint);
      } else {
        const pending: PendingCommand | undefined = this.commands.get(item.id);
        if (!pending || this.now() - pending.createdAt >= pending.command.ttlMs) continue;
        const endpoint: Endpoint | undefined = this.endpoints.get(item.droneId);
        if (!item.error && item.bytes && endpoint) this.transmit(item.bytes, endpoint);
        // Only the first attempt fails fast; a retry may still succeed after a rekey.
        else if (pending.attempts === 1) this.failCommand(item.id, new Error(item.error ?? "no authenticated endpoint"));
      }
    }
    this.schedule(shard);
  };

  private transmit = (bytes: ArrayBuffer, endpoint: Endpoint): void => {
    this.socket.send(Buffer.from(bytes), endpoint.port, endpoint.address,
      (error: Error | null): void => { if (error) this.emit("socketError", error); });
  };

  /** Called only for authenticated packets. */
  private heard = (packet: DataPacket): void => {
    const now: number = this.now();
    let link: Link | undefined = this.links.get(packet.senderId);
    const isNew: boolean = !link;
    if (!link) {
      link = { heardAt: now, state: "UP", epoch: packet.epoch, epochStartedAt: now, nextHeartbeatAt: now };
      this.links.set(packet.senderId, link);
    }
    link.heardAt = now;
    if (link.epoch !== packet.epoch) {
      link.epoch = packet.epoch;
      link.epochStartedAt = now;
    }
    if (isNew) this.emit("linkState", packet.senderId, link.state);
    else this.setLinkState(packet.senderId, link, "UP");
    if (packet.type !== "ACK") return;
    for (const [id, pending] of this.commands) {
      if (pending.droneId !== packet.senderId || pending.command.cmdId !== packet.payload.cmdId) continue;
      if (packet.payload.result !== 0) {
        this.failCommand(id, new Error(`drone rejected command (result ${packet.payload.result})`));
      } else {
        this.commands.delete(id);
        pending.resolve();
      }
    }
  };

  private setLinkState = (droneId: number, link: Link, state: LinkState): void => {
    if (link.state === state) return;
    link.state = state;
    this.emit("linkState", droneId, state);
  };

  private shardPeers = (index: number): number[] => {
    return this.options.peers
      .filter((peer: StationOptions["peers"][number]): boolean => peer.id % this.options.workers === index)
      .map((peer: StationOptions["peers"][number]): number => peer.id);
  };

  /** Drop everything tied to the sessions of a dead or replaced worker. */
  private retireShard = (index: number, shard: Shard, error: Error): void => {
    shard.active = false;
    shard.queue = [];
    shard.telemetryCount = 0;
    shard.inFlight = null;
    for (const droneId of this.shardPeers(index)) this.endpoints.delete(droneId);
    for (const [id, pending] of this.commands) {
      if (pending.droneId % this.options.workers === index) this.failCommand(id, error);
    }
  };

  /** The first crash respawns at once; repeated crashes back off. */
  private scheduleRespawn = (index: number): void => {
    const respawn: { failures: number; lastAt: number; at?: number; } = this.respawns[index]!;
    const now: number = this.now();
    const { respawnBackoffMs: base, respawnBackoffMaxMs: max }: LinkConfig = this.config;
    if (now - respawn.lastAt > max * 2) respawn.failures = 0;
    respawn.lastAt = now;
    const delay: number = respawn.failures === 0 ? 0 : Math.min(max, base * 2 ** (respawn.failures - 1));
    respawn.failures++;
    respawn.at = now + delay;
    if (delay === 0) this.respawn(index);
  };

  private respawn = (index: number): void => {
    this.respawns[index]!.at = undefined;
    try {
      this.shards[index] = this.createShard(index);
    } catch (error: unknown) {
      this.emit("workerError", index, error);
      this.scheduleRespawn(index);
      return;
    }
    // Sessions are gone: each drone rekeys once it notices the silence.
    this.emit("handshakeRequired", this.shardPeers(index));
  };

  /** Recreate a shard without retaining sessions or sequence numbers. */
  restartWorker = async (index: number): Promise<void> => {
    const old: Shard = this.shards[index];
    if (!old || this.closed) throw new RangeError("invalid worker");
    if (!old.active && old.worker.threadId !== -1) throw new Error("worker restart already in progress");
    this.retireShard(index, old, new Error("worker restarted"));
    await old.worker.terminate();
    if (this.closed || this.shards[index] !== old) return;
    this.respawn(index);
  };

  close = async (): Promise<void> => {
    if (this.closed) return;
    this.closed = true;
    clearInterval(this.timer);
    this.shards.forEach((shard: Shard, index: number): void => this.retireShard(index, shard, new Error("station closed")));
    await Promise.all(this.shards.map((shard: Shard): Promise<number> => shard.worker.terminate()));
    if (this.started) await new Promise<void>((resolve: () => void): Socket => this.socket.close((): void => resolve()));
  };
}
