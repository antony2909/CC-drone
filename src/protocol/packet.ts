import {
  HANDSHAKE_FRAGMENT_SIZE,
  PACKET_OFFSETS,
  PACKET_SIZE,
  PAYLOAD_OFFSETS,
  PAYLOAD_SIZE,
  PROTOCOL_VERSION,
} from "./layout.ts";

export const PACKET_TYPES = {
  HELLO: 1,
  HELLO_ACK: 2,
  TELEMETRY: 3,
  NAV_INTEGRITY: 4,
  COMMAND: 5,
  ACK: 6,
  HEARTBEAT: 7,
  ALERT: 8,
} as const;

export type PacketType = keyof typeof PACKET_TYPES;
export type DataPacketType = "TELEMETRY" | "NAV_INTEGRITY" | "COMMAND" | "ACK" | "HEARTBEAT" | "ALERT";
export type HandshakePacketType = "HELLO" | "HELLO_ACK";

export interface PacketHeader {
  senderId: number;
  destId: number;
  epoch: number;
  seq: number;
  timeMs: number;
  flags?: number;
}

export interface Telemetry {
  lat: number;
  lon: number;
  altM: number;
  vNorth: number;
  vEast: number;
  vDown: number;
  battery: number;
}

export interface NavIntegrity {
  sats: number;
  hdop: number;
  cn0Mean: number;
  cn0StdDev: number;
  gpsClockOffsetMs: number;
  imuResidualDm: number;
  baroGpsDiffDm: number;
  fixType: number;
}

export interface Command {
  cmdId: number;
  opcode: 1 | 2 | 3 | 4;
  param: number;
  lat: number;
  lon: number;
  altM: number;
  ttlMs: number;
}

export interface Ack {
  cmdId: number;
  result: number;
}

export interface Heartbeat {
  state: number;
}

export interface Alert {
  code: number;
  score: number;
  evidence: number;
}

export type DataPayloads = {
  TELEMETRY: Telemetry;
  NAV_INTEGRITY: NavIntegrity;
  COMMAND: Command;
  ACK: Ack;
  HEARTBEAT: Heartbeat;
  ALERT: Alert;
};

export type DataPacket = {
  [T in DataPacketType]: PacketHeader & { type: T; payload: DataPayloads[T] }
}[DataPacketType];

export type HandshakeFragment = PacketHeader & {
  type: HandshakePacketType;
  fragmentIndex: 0 | 1;
  fragment: Uint8Array;
};

export type Packet = DataPacket | HandshakeFragment;

export type DecodeResult =
  | { ok: true; packet: Packet }
  | { ok: false; reason: string };

const assertIntegerRange = (value: number, min: number, max: number, name: string): void => {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer from ${min} to ${max}`);
  }
};

const writeField = (
  buffer: Buffer,
  method: "writeUInt8" | "writeUInt16BE" | "writeInt8" | "writeInt16BE" | "writeUInt32BE" | "writeInt32BE",
  offset: number,
  value: number,
  min: number,
  max: number,
  name: string,
): void => {
  assertIntegerRange(value, min, max, name);
  switch (method) {
    case "writeUInt8": buffer.writeUInt8(value, offset); break;
    case "writeUInt16BE": buffer.writeUInt16BE(value, offset); break;
    case "writeInt8": buffer.writeInt8(value, offset); break;
    case "writeInt16BE": buffer.writeInt16BE(value, offset); break;
    case "writeUInt32BE": buffer.writeUInt32BE(value, offset); break;
    case "writeInt32BE": buffer.writeInt32BE(value, offset); break;
  }
};

const encodePayload = <T extends DataPacketType>(type: T, payload: DataPayloads[T]): Buffer => {
  const buffer: Buffer = Buffer.alloc(PAYLOAD_SIZE);
  const offsets: typeof PAYLOAD_OFFSETS = PAYLOAD_OFFSETS;
  switch (type) {
    case "TELEMETRY": {
      const value: Telemetry = payload as Telemetry;
      writeField(buffer, "writeInt32BE", offsets.telemetry.lat, value.lat, -0x80000000, 0x7fffffff, "lat");
      writeField(buffer, "writeInt32BE", offsets.telemetry.lon, value.lon, -0x80000000, 0x7fffffff, "lon");
      writeField(buffer, "writeInt16BE", offsets.telemetry.altM, value.altM, -0x8000, 0x7fff, "altM");
      writeField(buffer, "writeInt16BE", offsets.telemetry.vNorth, value.vNorth, -0x8000, 0x7fff, "vNorth");
      writeField(buffer, "writeInt16BE", offsets.telemetry.vEast, value.vEast, -0x8000, 0x7fff, "vEast");
      writeField(buffer, "writeInt8", offsets.telemetry.vDown, value.vDown, -0x80, 0x7f, "vDown");
      writeField(buffer, "writeUInt8", offsets.telemetry.battery, value.battery, 0, 100, "battery");
      break;
    }
    case "NAV_INTEGRITY": {
      const value: NavIntegrity = payload as NavIntegrity;
      writeField(buffer, "writeUInt8", offsets.navIntegrity.sats, value.sats, 0, 0xff, "sats");
      writeField(buffer, "writeUInt8", offsets.navIntegrity.hdop, value.hdop, 0, 0xff, "hdop");
      writeField(buffer, "writeUInt8", offsets.navIntegrity.cn0Mean, value.cn0Mean, 0, 0xff, "cn0Mean");
      writeField(buffer, "writeUInt8", offsets.navIntegrity.cn0StdDev, value.cn0StdDev, 0, 0xff, "cn0StdDev");
      writeField(buffer, "writeInt32BE", offsets.navIntegrity.gpsClockOffsetMs, value.gpsClockOffsetMs, -0x80000000, 0x7fffffff, "gpsClockOffsetMs");
      writeField(buffer, "writeUInt16BE", offsets.navIntegrity.imuResidualDm, value.imuResidualDm, 0, 0xffff, "imuResidualDm");
      writeField(buffer, "writeInt16BE", offsets.navIntegrity.baroGpsDiffDm, value.baroGpsDiffDm, -0x8000, 0x7fff, "baroGpsDiffDm");
      writeField(buffer, "writeUInt8", offsets.navIntegrity.fixType, value.fixType, 0, 0xff, "fixType");
      break;
    }
    case "COMMAND": {
      const value: Command = payload as Command;
      writeField(buffer, "writeUInt16BE", offsets.command.cmdId, value.cmdId, 0, 0xffff, "cmdId");
      writeField(buffer, "writeUInt8", offsets.command.opcode, value.opcode, 1, 4, "opcode");
      writeField(buffer, "writeUInt8", offsets.command.param, value.param, 0, 0xff, "param");
      writeField(buffer, "writeInt32BE", offsets.command.lat, value.lat, -0x80000000, 0x7fffffff, "lat");
      writeField(buffer, "writeInt32BE", offsets.command.lon, value.lon, -0x80000000, 0x7fffffff, "lon");
      writeField(buffer, "writeInt16BE", offsets.command.altM, value.altM, -0x8000, 0x7fff, "altM");
      writeField(buffer, "writeUInt16BE", offsets.command.ttlMs, value.ttlMs, 0, 0xffff, "ttlMs");
      break;
    }
    case "ACK": {
      const value: Ack = payload as Ack;
      writeField(buffer, "writeUInt16BE", offsets.ack.cmdId, value.cmdId, 0, 0xffff, "cmdId");
      writeField(buffer, "writeUInt8", offsets.ack.result, value.result, 0, 0xff, "result");
      break;
    }
    case "HEARTBEAT": {
      const value: Heartbeat = payload as Heartbeat;
      writeField(buffer, "writeUInt8", offsets.heartbeat.state, value.state, 0, 0xff, "state");
      break;
    }
    case "ALERT": {
      const value: Alert = payload as Alert;
      writeField(buffer, "writeUInt8", offsets.alert.code, value.code, 0, 0xff, "code");
      writeField(buffer, "writeUInt8", offsets.alert.score, value.score, 0, 0xff, "score");
      writeField(buffer, "writeUInt16BE", offsets.alert.evidence, value.evidence, 0, 0xffff, "evidence");
      break;
    }
  }
  return buffer;
};

const assertZeroRange = (buffer: Buffer, start: number, length: number, name: string): void => {
  for (let i: number = start; i < start + length; i++) {
    if (buffer[i] !== 0) throw new RangeError(`${name} must be zero`);
  }
};

const decodePayload = <T extends DataPacketType>(type: T, buffer: Buffer): DataPayloads[T] => {
  const o: typeof PAYLOAD_OFFSETS = PAYLOAD_OFFSETS;
  let value: DataPayloads[DataPacketType] | undefined;
  switch (type) {
    case "TELEMETRY":
      value = {
        lat: buffer.readInt32BE(o.telemetry.lat),
        lon: buffer.readInt32BE(o.telemetry.lon),
        altM: buffer.readInt16BE(o.telemetry.altM),
        vNorth: buffer.readInt16BE(o.telemetry.vNorth),
        vEast: buffer.readInt16BE(o.telemetry.vEast),
        vDown: buffer.readInt8(o.telemetry.vDown),
        battery: buffer.readUInt8(o.telemetry.battery),
      };
      if (value.battery > 100) throw new RangeError("battery percentage must be from 0 to 100");
      break;
    case "NAV_INTEGRITY":
      assertZeroRange(buffer, o.navIntegrity.reserved, 3, "NAV_INTEGRITY reserved bytes");
      value = {
        sats: buffer.readUInt8(o.navIntegrity.sats),
        hdop: buffer.readUInt8(o.navIntegrity.hdop),
        cn0Mean: buffer.readUInt8(o.navIntegrity.cn0Mean),
        cn0StdDev: buffer.readUInt8(o.navIntegrity.cn0StdDev),
        gpsClockOffsetMs: buffer.readInt32BE(o.navIntegrity.gpsClockOffsetMs),
        imuResidualDm: buffer.readUInt16BE(o.navIntegrity.imuResidualDm),
        baroGpsDiffDm: buffer.readInt16BE(o.navIntegrity.baroGpsDiffDm),
        fixType: buffer.readUInt8(o.navIntegrity.fixType),
      };
      break;
    case "COMMAND":
      value = {
        cmdId: buffer.readUInt16BE(o.command.cmdId),
        opcode: buffer.readUInt8(o.command.opcode) as Command["opcode"],
        param: buffer.readUInt8(o.command.param),
        lat: buffer.readInt32BE(o.command.lat),
        lon: buffer.readInt32BE(o.command.lon),
        altM: buffer.readInt16BE(o.command.altM),
        ttlMs: buffer.readUInt16BE(o.command.ttlMs),
      };
      if (value.opcode < 1 || value.opcode > 4) throw new RangeError("unsupported command opcode");
      break;
    case "ACK":
      assertZeroRange(buffer, o.ack.reserved, PAYLOAD_SIZE - o.ack.reserved, "ACK reserved bytes");
      value = {
        cmdId: buffer.readUInt16BE(o.ack.cmdId),
        result: buffer.readUInt8(o.ack.result),
      };
      break;
    case "HEARTBEAT":
      assertZeroRange(buffer, o.heartbeat.reserved, PAYLOAD_SIZE - o.heartbeat.reserved, "HEARTBEAT reserved bytes");
      value = { state: buffer.readUInt8(o.heartbeat.state) };
      break;
    case "ALERT":
      assertZeroRange(buffer, o.alert.reserved, PAYLOAD_SIZE - o.alert.reserved, "ALERT reserved bytes");
      value = {
        code: buffer.readUInt8(o.alert.code),
        score: buffer.readUInt8(o.alert.score),
        evidence: buffer.readUInt16BE(o.alert.evidence),
      };
      break;
  }
  if (!value) throw new RangeError("unsupported payload type");
  return value as DataPayloads[T];
};

const writeHeader = (buffer: Buffer, packet: Packet): void => {
  const { senderId, destId, epoch }: Packet = packet;
  writeField(buffer, "writeUInt8", PACKET_OFFSETS.versionType, (PROTOCOL_VERSION << 4) | PACKET_TYPES[packet.type], 0, 0xff, "version/type");
  writeField(buffer, "writeUInt8", PACKET_OFFSETS.flags, packet.type === "HELLO" || packet.type === "HELLO_ACK"
    ? packet.fragmentIndex
    : packet.flags ?? 0, 0, 0xff, "flags");
  writeField(buffer, "writeUInt16BE", PACKET_OFFSETS.senderId, senderId, 0, 0xffff, "senderId");
  writeField(buffer, "writeUInt16BE", PACKET_OFFSETS.destId, destId, 0, 0xffff, "destId");
  writeField(buffer, "writeUInt16BE", PACKET_OFFSETS.epoch, epoch, 0, 0xffff, "epoch");
  writeField(buffer, "writeUInt32BE", PACKET_OFFSETS.seq, packet.seq, 0, 0xffffffff, "seq");
  writeField(buffer, "writeUInt32BE", PACKET_OFFSETS.timeMs, packet.timeMs, 0, 0xffffffff, "timeMs");
};

export const encodePacket = (packet: Packet): Buffer => {
  const buffer: Buffer = Buffer.alloc(PACKET_SIZE);
  if ((packet.type === "HELLO" || packet.type === "HELLO_ACK")
    && packet.fragmentIndex !== 0 && packet.fragmentIndex !== 1) {
    throw new RangeError("handshake fragment index must be 0 or 1");
  }
  writeHeader(buffer, packet);
  if (packet.type === "HELLO" || packet.type === "HELLO_ACK") {
    if (packet.seq !== 0 || packet.timeMs !== 0) throw new RangeError("handshake seq and timeMs must be zero");
    if (packet.fragment.length !== HANDSHAKE_FRAGMENT_SIZE) throw new RangeError("handshake fragment must be 32 bytes");
    const fragment: Buffer = Buffer.from(packet.fragment);
    if (packet.fragmentIndex === 1) assertZeroRange(fragment, PAYLOAD_SIZE, PAYLOAD_SIZE, "handshake padding");
    fragment.copy(buffer, PACKET_OFFSETS.payload);
  } else {
    encodePayload(packet.type, (packet as DataPacket).payload).copy(buffer, PACKET_OFFSETS.payload);
  }
  return buffer;
};

export const encodeHandshakePackets = (
  type: HandshakePacketType,
  header: Pick<PacketHeader, "senderId" | "destId" | "epoch">,
  message: Uint8Array,
): [Buffer, Buffer] => {
  if (message.length !== PACKET_SIZE) throw new RangeError("handshake message must be 48 bytes");
  const bytes: Buffer = Buffer.from(message);
  const common: { seq: number; timeMs: number; destId: number; epoch: number; senderId: number; } = { ...header, seq: 0, timeMs: 0 };
  const first: Buffer = Buffer.alloc(HANDSHAKE_FRAGMENT_SIZE);
  const second: Buffer = Buffer.alloc(HANDSHAKE_FRAGMENT_SIZE);
  bytes.copy(first, 0, 0, HANDSHAKE_FRAGMENT_SIZE);
  bytes.copy(second, 0, HANDSHAKE_FRAGMENT_SIZE, PACKET_SIZE);
  return [
    encodePacket({ ...common, type, fragmentIndex: 0, fragment: first }),
    encodePacket({ ...common, type, fragmentIndex: 1, fragment: second }),
  ];
};

const packetTypeFromId = (id: number): PacketType | undefined => {
  return (Object.keys(PACKET_TYPES) as PacketType[])
    .find((type: PacketType): boolean => PACKET_TYPES[type] === id);
};

export const decodePacket = (input: Uint8Array): DecodeResult => {
  if (input.length !== PACKET_SIZE) return { ok: false, reason: "packet length must be 48 bytes" };
  const bytes: Buffer = Buffer.from(input);
  const versionType: number = bytes.readUInt8(PACKET_OFFSETS.versionType);
  const version: number = versionType >>> 4;
  if (version !== PROTOCOL_VERSION) return { ok: false, reason: "unsupported protocol version" };
  const type: "TELEMETRY" | "NAV_INTEGRITY" | "COMMAND" | "ACK" | "HEARTBEAT" | "ALERT" | "HELLO" | "HELLO_ACK" | undefined = packetTypeFromId(versionType & 0x0f);
  if (!type) return { ok: false, reason: "unsupported packet type" };

  const flags: number = bytes.readUInt8(PACKET_OFFSETS.flags);
  const header: { senderId: number; destId: number; epoch: number; seq: number; timeMs: number; flags: number; } = {
    senderId: bytes.readUInt16BE(PACKET_OFFSETS.senderId),
    destId: bytes.readUInt16BE(PACKET_OFFSETS.destId),
    epoch: bytes.readUInt16BE(PACKET_OFFSETS.epoch),
    seq: bytes.readUInt32BE(PACKET_OFFSETS.seq),
    timeMs: bytes.readUInt32BE(PACKET_OFFSETS.timeMs),
    flags,
  };
  const payload: Buffer = bytes.subarray(PACKET_OFFSETS.payload);
  try {
    if (type === "HELLO" || type === "HELLO_ACK") {
      if (flags !== 0 && flags !== 1) return { ok: false, reason: "invalid handshake fragment index" };
      if (header.seq !== 0 || header.timeMs !== 0) return { ok: false, reason: "handshake seq and timeMs must be zero" };
      if (flags === 1) assertZeroRange(payload, PAYLOAD_SIZE, PAYLOAD_SIZE, "handshake padding");
      return {
        ok: true,
        packet: {
          ...header,
          type,
          fragmentIndex: flags,
          fragment: Buffer.from(payload),
        },
      };
    }
    const dataHeader: PacketHeader & { type: DataPacketType; } = { ...header, type } as PacketHeader & { type: DataPacketType };
    return {
      ok: true,
      packet: {
        ...dataHeader,
        payload: decodePayload(type, payload),
      } as DataPacket,
    };
  } catch (error: unknown) {
    return {
      ok: false,
      reason: error instanceof Error ? error.message : "invalid packet payload",
    };
  }
};
