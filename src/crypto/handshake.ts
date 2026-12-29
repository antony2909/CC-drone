import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { PACKET_OFFSETS, PACKET_SIZE, PROTOCOL_VERSION } from "../protocol/layout.ts";
import {
  decodePacket,
  encodeHandshakePackets,
  type DataPacket,
  type DecodeResult,
  type HandshakeFragment,
  type HandshakePacketType,
  type Command,
  PACKET_TYPES,
} from "../protocol/packet.ts";
import { LINK_CONFIG, linkStateFor, type LinkConfig, type LinkState } from "../workers/messages.ts";
import { NoiseKKHandshake, type NoiseKKSplit } from "./noise.ts";
import { DataSession } from "./session.ts";

const TIMEOUT_MS = 2_000;

export interface ReassembledHandshake {
  type: HandshakePacketType;
  senderId: number;
  destId: number;
  epoch: number;
  message: Buffer;
}

interface PartialHandshake {
  type: HandshakePacketType;
  destId: number;
  epoch: number;
  expiresAt: number;
  fragments: [Buffer | undefined, Buffer | undefined];
}

/** Reassembles at most one handshake per sender. The deadline is not extended by retries. */
export class HandshakeReassembler {
  private readonly pending = new Map<number, PartialHandshake>();
  private readonly now: () => number;

  constructor(now: () => number = Date.now) {
    this.now = now;
  }

  expire = (): void => {
    const now: number = this.now();
    for (const [sender, partial] of this.pending) {
      if (now >= partial.expiresAt) this.pending.delete(sender);
    }
  };

  accept = (input: Uint8Array): ReassembledHandshake | null => {
    this.expire();
    if (!(input instanceof Uint8Array)) return null;
    const decoded: DecodeResult = decodePacket(input);
    if (!decoded.ok || !("fragmentIndex" in decoded.packet)) return null;
    const packet: HandshakeFragment = decoded.packet;
    let partial: PartialHandshake | undefined = this.pending.get(packet.senderId);
    if (partial && packet.epoch < partial.epoch) return null;
    if (!partial || packet.epoch > partial.epoch) {
      partial = {
        type: packet.type,
        destId: packet.destId,
        epoch: packet.epoch,
        expiresAt: this.now() + TIMEOUT_MS,
        fragments: [undefined, undefined],
      };
      this.pending.set(packet.senderId, partial);
    }
    if (packet.type !== partial.type || packet.destId !== partial.destId) return null;
    const previous: Buffer | undefined = partial.fragments[packet.fragmentIndex];
    if (previous && !previous.equals(Buffer.from(packet.fragment))) return null;
    partial.fragments[packet.fragmentIndex] = Buffer.from(packet.fragment);
    const [first, second]: [Buffer | undefined, Buffer | undefined] = partial.fragments;
    if (!first || !second) return null;
    this.pending.delete(packet.senderId);
    return {
      type: packet.type,
      senderId: packet.senderId,
      destId: packet.destId,
      epoch: packet.epoch,
      message: Buffer.concat([first, second.subarray(0, 16)]),
    };
  };
}

export interface HandshakeCoordinatorOptions {
  role: "initiator" | "responder";
  localId: number;
  peerId: number;
  localStatic: KeyObject;
  remoteStatic: KeyObject | Uint8Array;
  /** Load from durable storage; use -1 only if no epoch has ever been confirmed. */
  lastConfirmedEpoch: number;
  /** Persist before a session is confirmed. Throw to reject the confirmation. */
  persistConfirmedEpoch: (epoch: number) => void;
  /** Optionally retain the current session while rekeying. */
  activeSession?: { epoch: number; session: DataSession };
  now?: () => number;
}

type Packets = [Buffer, Buffer];
type PendingInitiator = { epoch: number; ephemeral: KeyObject; hello: Packets };
type PendingResponder = { epoch: number; hello: Buffer; ack: Packets; session: DataSession };

export type HandshakeResult =
  | { type: "helloAck"; epoch: number; packets: Packets }
  | { type: "established"; epoch: number; heartbeat: Buffer };

const copyPackets = (packets: Packets): Packets => {
  return [Buffer.from(packets[0]), Buffer.from(packets[1])];
};

const prologue = (droneId: number, stationId: number, epoch: number): Buffer => {
  const suffix: Buffer = Buffer.alloc(7);
  suffix.writeUInt8(PROTOCOL_VERSION, 0);
  suffix.writeUInt16BE(droneId, 1);
  suffix.writeUInt16BE(stationId, 3);
  suffix.writeUInt16BE(epoch, 5);
  return Buffer.concat([Buffer.from("ccdrone-v1"), suffix]);
};

/** Coordinates one known peer. Persist epochs across restarts and create fresh keys on restart. */
export class HandshakeCoordinator {
  private readonly options: HandshakeCoordinatorOptions;
  private readonly reassembler: HandshakeReassembler;
  private confirmed: number;
  private active?: { epoch: number; session: DataSession };
  private initiator?: PendingInitiator;
  private responder?: PendingResponder;
  private confirmedReply?: { epoch: number; hello: Buffer; ack: Packets };

  constructor(options: HandshakeCoordinatorOptions) {
    for (const id of [options.localId, options.peerId]) {
      if (!Number.isInteger(id) || id < 0 || id > 0xffff) throw new RangeError("invalid peer id");
    }
    if ((options.role !== "initiator" && options.role !== "responder")
      || !Number.isInteger(options.lastConfirmedEpoch)
      || options.lastConfirmedEpoch < -1 || options.lastConfirmedEpoch > 0xffff
      || typeof options.persistConfirmedEpoch !== "function"
      || (options.activeSession && options.activeSession.epoch !== options.lastConfirmedEpoch)) {
      throw new RangeError("invalid handshake coordinator options");
    }
    this.options = options;
    this.confirmed = options.lastConfirmedEpoch;
    this.active = options.activeSession;
    this.reassembler = new HandshakeReassembler(options.now);
  }

  get lastConfirmedEpoch(): number { return this.confirmed; }
  get activeEpoch(): number | undefined { return this.active?.epoch; }

  private noise = (epoch: number, ephemeral?: KeyObject): NoiseKKHandshake => {
    const { role, localId, peerId, localStatic, remoteStatic }: HandshakeCoordinatorOptions = this.options;
    return new NoiseKKHandshake({
      role,
      localStatic,
      remoteStatic,
      ephemeral,
      prologue: prologue(role === "initiator" ? localId : peerId, role === "initiator" ? peerId : localId, epoch),
    });
  };

  /** Start or retry the same initiator handshake. A new attempt requires a higher epoch. */
  start = (epoch: number): Packets | null => {
    if (this.options.role !== "initiator" || !Number.isInteger(epoch)
      || epoch < 0 || epoch > 0xffff || epoch <= this.confirmed) return null;
    if (this.initiator && epoch <= this.initiator.epoch) {
      return epoch === this.initiator.epoch ? copyPackets(this.initiator.hello) : null;
    }
    const ephemeral: KeyObject = generateKeyPairSync("x25519").privateKey;
    const noise: NoiseKKHandshake = this.noise(epoch, ephemeral);
    const message: Buffer | null = noise.writeMessage();
    if (!message) return null;
    const hello: [Buffer, Buffer] = encodeHandshakePackets("HELLO", {
      senderId: this.options.localId, destId: this.options.peerId, epoch,
    }, message);
    this.initiator = { epoch, ephemeral, hello };
    return copyPackets(hello);
  };

  /** Invalid and unauthenticated fragments are dropped without changing a data session. */
  acceptHandshake = (input: Uint8Array): HandshakeResult | null => {
    if (!(input instanceof Uint8Array)) return null;
    const decoded: DecodeResult = decodePacket(input);
    if (!decoded.ok || !("fragmentIndex" in decoded.packet)) return null;
    const fragment: HandshakeFragment = decoded.packet;
    if (fragment.senderId !== this.options.peerId || fragment.destId !== this.options.localId
      || fragment.type !== (this.options.role === "initiator" ? "HELLO_ACK" : "HELLO")) return null;
    if (this.options.role === "initiator") {
      if (!this.initiator || fragment.epoch !== this.initiator.epoch) return null;
    } else {
      const cachedEpoch: number | undefined = this.confirmedReply?.epoch;
      if (fragment.epoch <= this.confirmed && fragment.epoch !== cachedEpoch) return null;
      if (this.responder && fragment.epoch < this.responder.epoch && fragment.epoch !== cachedEpoch) return null;
    }
    const assembled: ReassembledHandshake | null = this.reassembler.accept(input);
    if (!assembled) return null;
    return this.options.role === "initiator" ? this.acceptAck(assembled) : this.acceptHello(assembled);
  };

  private acceptHello = (hello: ReassembledHandshake): HandshakeResult | null => {
    const cached: { epoch: number; hello: Buffer; ack: Packets; } | undefined = this.responder?.epoch === hello.epoch ? this.responder
      : this.confirmedReply?.epoch === hello.epoch ? this.confirmedReply : undefined;
    if (cached) {
      return cached.hello.equals(hello.message)
        ? { type: "helloAck", epoch: hello.epoch, packets: copyPackets(cached.ack) } : null;
    }
    if (hello.epoch <= this.confirmed || (this.responder && hello.epoch <= this.responder.epoch)) return null;
    const noise: NoiseKKHandshake = this.noise(hello.epoch);
    const payload: Buffer | null = noise.readMessage(hello.message);
    if (!payload || payload.length !== 0) return null;
    const message: Buffer | null = noise.writeMessage();
    const split: NoiseKKSplit | null = noise.split();
    if (!message || !split) return null;
    const ack: [Buffer, Buffer] = encodeHandshakePackets("HELLO_ACK", {
      senderId: this.options.localId, destId: this.options.peerId, epoch: hello.epoch,
    }, message);
    this.responder = {
      epoch: hello.epoch, hello: Buffer.from(hello.message), ack,
      session: new DataSession({ ...split, senderId: this.options.localId, peerId: this.options.peerId, epoch: hello.epoch }),
    };
    return { type: "helloAck", epoch: hello.epoch, packets: copyPackets(ack) };
  };

  private acceptAck = (ack: ReassembledHandshake): HandshakeResult | null => {
    const pending: PendingInitiator | undefined = this.initiator;
    if (!pending || ack.epoch !== pending.epoch) return null;
    const noise: NoiseKKHandshake = this.noise(pending.epoch, pending.ephemeral);
    if (!noise.writeMessage()) return null;
    const payload: Buffer | null = noise.readMessage(ack.message);
    if (!payload || payload.length !== 0) return null;
    const split: NoiseKKSplit | null = noise.split();
    if (!split) return null;
    const session: DataSession = new DataSession({ ...split, senderId: this.options.localId, peerId: this.options.peerId, epoch: ack.epoch });
    try {
      this.options.persistConfirmedEpoch(ack.epoch);
    } catch {
      return null;
    }
    this.confirmed = ack.epoch;
    this.active = { epoch: ack.epoch, session };
    this.initiator = undefined;
    return { type: "established", epoch: ack.epoch, heartbeat: session.seal({ type: "HEARTBEAT", timeMs: 0, payload: { state: 0 } }) };
  };

  /** Sends only on the confirmed session, including while a responder is rekeying. */
  sealData = (packet: Parameters<DataSession["seal"]>[0]): Buffer | null => {
    return this.active?.session.seal(packet) ?? null;
  };

  /** Promote a responder's pending session only after a valid data packet and persistence. */
  openData = (input: Uint8Array): DataPacket | null => {
    if (!(input instanceof Uint8Array) || input.length !== PACKET_SIZE) return null;
    const epoch: number = Buffer.from(input).readUInt16BE(PACKET_OFFSETS.epoch);
    if (this.responder && epoch === this.responder.epoch) {
      const packet: DataPacket | null = this.responder.session.open(input);
      if (!packet) return null;
      try {
        this.options.persistConfirmedEpoch(epoch);
      } catch {
        return null;
      }
      this.confirmed = epoch;
      this.active = { epoch, session: this.responder.session };
      this.confirmedReply = { epoch, hello: this.responder.hello, ack: this.responder.ack };
      this.responder = undefined;
      return packet;
    }
    return epoch === this.active?.epoch ? this.active.session.open(input) : null;
  };
}

export type FailsafeAction = "HOLD" | "RTL" | "LAND";

export interface DroneLinkOptions {
  coordinator: HandshakeCoordinator;
  send: (datagram: Buffer) => void;
  /** Runs once per cmdId; the returned ACK result is 0 on success. */
  execute: (command: Command) => number;
  failsafe: (action: FailsafeAction) => void;
  /** While true, RTL is replaced by LAND (inertial/baro only). */
  gpsSpoofed?: () => boolean;
  now?: () => number;
  random?: () => number;
  config?: Partial<LinkConfig>;
}

const REMEMBERED_COMMANDS = 256;

/** Drone side of the link: heartbeat, rekey with backoff, command dedupe and link-loss failsafe. */
export class DroneLink {
  private readonly options: DroneLinkOptions;
  private readonly config: LinkConfig;
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly results = new Map<number, number>();
  private readonly startedAt: number;
  private heardAt: number;
  private nextHeartbeatAt = 0;
  private lostAt = 0;
  private lastEpoch = -1;
  private rekey?: { epoch: number; attempts: number; at: number };
  state: LinkState = "UP";
  failsafeAction: FailsafeAction | null = null;

  constructor(options: DroneLinkOptions) {
    this.options = options;
    this.config = { ...LINK_CONFIG, ...options.config };
    this.now = options.now ?? ((): number => performance.now());
    this.random = options.random ?? Math.random;
    this.startedAt = this.now();
    this.heardAt = this.startedAt;
  }

  receive = (datagram: Uint8Array): void => {
    const { coordinator }: DroneLinkOptions = this.options;
    if (datagram.length !== PACKET_SIZE) return;
    if ((datagram[0]! & 0x0f) === PACKET_TYPES.HELLO_ACK) {
      const result: HandshakeResult | null = coordinator.acceptHandshake(datagram);
      if (result?.type !== "established") return;
      this.heard();
      this.options.send(result.heartbeat);
      this.nextHeartbeatAt = this.now() + this.config.heartbeatMs;
      return;
    }
    const packet: DataPacket | null = coordinator.openData(datagram);
    if (!packet) return;
    this.heard();
    if (packet.type !== "COMMAND") return;
    const { cmdId }: Command = packet.payload;
    let result: number | undefined = this.results.get(cmdId);
    if (result === undefined) {
      try {
        result = this.options.execute(packet.payload);
      } catch {
        result = 1;
      }
      this.results.set(cmdId, result);
      if (this.results.size > REMEMBERED_COMMANDS) this.results.delete(this.results.keys().next().value!);
    }
    this.sealAndSend({ type: "ACK", timeMs: this.timeMs(), payload: { cmdId, result } });
  };

  /** Drive all timers; call at least every `tickMs`. */
  tick = (): void => {
    const now: number = this.now();
    const silent: number = now - this.heardAt;
    this.state = linkStateFor(silent, this.config);
    if (this.state === "LOST") this.applyFailsafe(now);
    const connected: boolean = this.options.coordinator.activeEpoch !== undefined;
    if (connected && now >= this.nextHeartbeatAt) {
      this.sealAndSend({ type: "HEARTBEAT", timeMs: this.timeMs(), payload: { state: 0 } });
      this.nextHeartbeatAt = now + this.config.heartbeatMs;
    }
    // A silent station (for example a respawned worker without our session) needs a new handshake.
    if (!connected || silent >= this.config.degradedMs) this.retryHandshake(now);
  };

  private retryHandshake = (now: number): void => {
    const { coordinator, send }: DroneLinkOptions = this.options;
    const { handshakeBackoffMs: base, handshakeBackoffMaxMs: max }: LinkConfig = this.config;
    if (!this.rekey) {
      const epoch: number = Math.max(this.lastEpoch, coordinator.lastConfirmedEpoch) + 1;
      this.lastEpoch = epoch;
      this.rekey = { epoch, attempts: 0, at: now + this.random() * base };
    }
    if (now < this.rekey.at) return;
    coordinator.start(this.rekey.epoch)?.forEach((datagram: Buffer): void => send(datagram));
    const delay: number = Math.min(max, base * 2 ** this.rekey.attempts++);
    this.rekey.at = now + delay * (0.5 + this.random() * 0.5);
  };

  private applyFailsafe = (now: number): void => {
    const spoofed: boolean = this.options.gpsSpoofed?.() ?? false;
    let next: FailsafeAction | null = null;
    if (this.failsafeAction === null) {
      next = "HOLD";
      this.lostAt = now;
    } else if (this.failsafeAction === "HOLD" && now - this.lostAt >= this.config.rtlDelayMs) {
      next = spoofed ? "LAND" : "RTL";
    } else if (this.failsafeAction === "RTL" && spoofed) {
      next = "LAND";
    }
    if (!next) return;
    this.failsafeAction = next;
    this.options.failsafe(next);
  };

  /** A restored link re-arms the failsafe but leaves the vehicle mode to the operator. */
  private heard = (): void => {
    this.heardAt = this.now();
    this.state = "UP";
    this.failsafeAction = null;
    this.rekey = undefined;
  };

  private timeMs = (): number => {
    return Math.floor(this.now() - this.startedAt) >>> 0;
  };

  private sealAndSend = (packet: Parameters<DataSession["seal"]>[0]): void => {
    const datagram: Buffer | null = this.options.coordinator.sealData(packet);
    if (datagram) this.options.send(datagram);
  };
}
