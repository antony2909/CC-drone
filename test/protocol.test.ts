import assert from "node:assert/strict";
import test from "node:test";
import { PACKET_SIZE } from "../src/protocol/layout.ts";
import {
  decodePacket,
  encodeHandshakePackets,
  encodePacket,
  type DataPacket,
  type DecodeResult,
  type HandshakePacketType,
  type Packet,
} from "../src/protocol/packet.ts";

const header = {
  senderId: 0x1234,
  destId: 0,
  epoch: 0xabcd,
  seq: 0x10203040,
  timeMs: 0x50607080,
};

const dataPackets: [Extract<DataPacket, { type: "TELEMETRY" }>, ...DataPacket[]] = [
  { ...header, type: "TELEMETRY", payload: { lat: -900000000, lon: 1800000000, altM: -123, vNorth: 456, vEast: -789, vDown: -12, battery: 100 } },
  { ...header, type: "NAV_INTEGRITY", payload: { sats: 32, hdop: 15, cn0Mean: 42, cn0StdDev: 7, gpsClockOffsetMs: -123456, imuResidualDm: 65535, baroGpsDiffDm: -32768, fixType: 3 } },
  { ...header, type: "COMMAND", payload: { cmdId: 65535, opcode: 2, param: 255, lat: -2147483648, lon: 2147483647, altM: -32768, ttlMs: 65535 } },
  { ...header, type: "ACK", payload: { cmdId: 65535, result: 255 } },
  { ...header, type: "HEARTBEAT", payload: { state: 255 } },
  { ...header, type: "ALERT", payload: { code: 255, score: 255, evidence: 65535 } },
];

test("data packet payloads round-trip and retain the 48-byte wire layout", (): void => {
  for (const packet of dataPackets) {
    const encoded: Buffer = encodePacket(packet);
    assert.equal(encoded.length, PACKET_SIZE);
    const decoded: DecodeResult = decodePacket(encoded);
    assert.deepEqual(decoded, { ok: true, packet: { ...packet, flags: 0 } });
  }
});

test("handshake HELLO and HELLO_ACK fragments round-trip with zero padding", (): void => {
  const message: Buffer = Buffer.from(Array.from({ length: PACKET_SIZE }, (_: unknown, index: number): number => index));
  for (const type of ["HELLO", "HELLO_ACK"] satisfies HandshakePacketType[]) {
    const encoded: [Buffer, Buffer] = encodeHandshakePackets(type, { senderId: 7, destId: 0, epoch: 9 }, message);
    assert.equal(encoded.length, 2);
    assert.deepEqual(encoded[1].subarray(32), Buffer.alloc(16));
    const decoded: DecodeResult[] = encoded.map(decodePacket);
    assert.ok(decoded.every((entry: DecodeResult): boolean => entry.ok));
    if (decoded[0].ok && decoded[1].ok) {
      assert.equal(decoded[0].packet.type, type);
      assert.equal(decoded[1].packet.type, type);
      assert.equal(decoded[0].packet.fragmentIndex, 0);
      assert.equal(decoded[1].packet.fragmentIndex, 1);
      assert.deepEqual(Buffer.concat([decoded[0].packet.fragment, decoded[1].packet.fragment.subarray(0, 16)]), message);
    }
  }
});

test("rejects malformed length, version, unsupported type, and handshake padding without throwing", (): void => {
  const valid: Buffer = encodePacket(dataPackets[0]);
  assert.deepEqual(decodePacket(valid.subarray(0, valid.length - 1)).ok, false);

  const wrongVersion: Buffer = Buffer.from(valid);
  wrongVersion[0] = 0x20 | (wrongVersion[0] & 0x0f);
  assert.deepEqual(decodePacket(wrongVersion).ok, false);

  const wrongType: Buffer = Buffer.from(valid);
  wrongType[0] = 0x10 | 0x0f;
  assert.deepEqual(decodePacket(wrongType).ok, false);

  const [handshake]: [Buffer, Buffer] = encodeHandshakePackets("HELLO", { senderId: 1, destId: 0, epoch: 2 }, Buffer.alloc(PACKET_SIZE));
  const badPadding: Buffer = Buffer.from(handshake);
  badPadding[1] = 1;
  badPadding[32] = 1;
  assert.deepEqual(decodePacket(badPadding).ok, false);
});

test("rejects encoder values outside their wire ranges", (): void => {
  const bad: Extract<DataPacket, { type: "TELEMETRY" }> = {
    ...dataPackets[0], payload: { ...dataPackets[0].payload, battery: 101 },
  };
  assert.throws((): Buffer => encodePacket(bad), RangeError);
});

test("decoder rejects nonzero reserved bytes", (): void => {
  const reserved: Buffer = Buffer.from(encodePacket(dataPackets[3]));
  reserved[16 + 3] = 1;
  assert.equal(decodePacket(reserved).ok, false);
});

test("packet type union includes only supported data packets", (): void => {
  const decoded: DecodeResult = decodePacket(encodePacket(dataPackets[5]));
  assert.ok(decoded.ok);
  if (decoded.ok) assert.equal((decoded.packet as Packet).type, "ALERT");
});
