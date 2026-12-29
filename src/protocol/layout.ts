export const PACKET_SIZE = 48;
export const HEADER_SIZE = 16;
export const PAYLOAD_SIZE = 16;
export const TAG_SIZE = 16;
export const HANDSHAKE_FRAGMENT_SIZE = PAYLOAD_SIZE + TAG_SIZE;
export const PROTOCOL_VERSION = 1;

export const PACKET_OFFSETS = {
  versionType: 0,
  flags: 1,
  senderId: 2,
  destId: 4,
  epoch: 6,
  seq: 8,
  timeMs: 12,
  payload: HEADER_SIZE,
} as const;

export const PAYLOAD_OFFSETS = {
  telemetry: {
    lat: 0,
    lon: 4,
    altM: 8,
    vNorth: 10,
    vEast: 12,
    vDown: 14,
    battery: 15,
  },
  navIntegrity: {
    sats: 0,
    hdop: 1,
    cn0Mean: 2,
    cn0StdDev: 3,
    gpsClockOffsetMs: 4,
    imuResidualDm: 8,
    baroGpsDiffDm: 10,
    fixType: 12,
    reserved: 13,
  },
  command: {
    cmdId: 0,
    opcode: 2,
    param: 3,
    lat: 4,
    lon: 8,
    altM: 12,
    ttlMs: 14,
  },
  ack: {
    cmdId: 0,
    result: 2,
    reserved: 3,
  },
  heartbeat: {
    state: 0,
    reserved: 1,
  },
  alert: {
    code: 0,
    score: 1,
    evidence: 2,
    reserved: 4,
  },
} as const;
