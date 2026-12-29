import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { test } from "node:test";
import {
  generateX25519KeyPair,
  loadX25519PrivateKey,
  loadX25519PublicKey,
  x25519PrivateKeyFromRaw,
  x25519PublicKeyFromRaw,
  x25519PublicKeyRaw,
} from "../src/crypto/keys.ts";
import { NoiseCipherState, NoiseKKHandshake, type NoiseKKOptions, type NoiseKKSplit } from "../src/crypto/noise.ts";

interface Vector {
  protocol_name: string;
  init_prologue: string;
  init_static: string;
  init_ephemeral: string;
  init_remote_static: string;
  resp_prologue: string;
  resp_static: string;
  resp_ephemeral: string;
  resp_remote_static: string;
  handshake_hash: string;
  messages: { payload: string; ciphertext: string }[];
}

const vectors = JSON.parse(readFileSync(new URL("./vectors/cacophony.txt", import.meta.url), "utf8")) as { vectors: Vector[] };
const vector = vectors.vectors.find((v: Vector): boolean => v.protocol_name === "Noise_KK_25519_ChaChaPoly_SHA256");
assert.ok(vector);
const v = vector;
const hex = (value: string): Buffer => Buffer.from(value, "hex");

const pair = (initOverrides: Partial<NoiseKKOptions> = {}, respOverrides: Partial<NoiseKKOptions> = {}): { init: NoiseKKHandshake; resp: NoiseKKHandshake; } => {
  return {
    init: new NoiseKKHandshake({
      role: "initiator",
      localStatic: x25519PrivateKeyFromRaw(hex(v.init_static)),
      remoteStatic: hex(v.init_remote_static),
      ephemeral: x25519PrivateKeyFromRaw(hex(v.init_ephemeral)),
      prologue: hex(v.init_prologue),
      ...initOverrides,
    }),
    resp: new NoiseKKHandshake({
      role: "responder",
      localStatic: x25519PrivateKeyFromRaw(hex(v.resp_static)),
      remoteStatic: hex(v.resp_remote_static),
      ephemeral: x25519PrivateKeyFromRaw(hex(v.resp_ephemeral)),
      prologue: hex(v.resp_prologue),
      ...respOverrides,
    }),
  };
};

test("Cacophony KK SHA256 handshake and both transport directions", (): void => {
  const { init, resp }: { init: NoiseKKHandshake; resp: NoiseKKHandshake; } = pair();
  assert.equal(resp.writeMessage(), null);
  assert.equal(init.readMessage(Buffer.alloc(48)), null);
  assert.equal(init.split(), null);
  for (let i: number = 0; i < 2; i++) {
    const sender: NoiseKKHandshake = i === 0 ? init : resp;
    const receiver: NoiseKKHandshake = i === 0 ? resp : init;
    const message: Buffer | null = sender.writeMessage(hex(v.messages[i].payload));
    assert.deepEqual(message, hex(v.messages[i].ciphertext));
    assert.deepEqual(receiver.readMessage(message!), hex(v.messages[i].payload));
  }
  const a: NoiseKKSplit | null = init.split();
  const b: NoiseKKSplit | null = resp.split();
  assert.ok(a && b);
  assert.deepEqual(a.handshakeHash, hex(v.handshake_hash));
  assert.deepEqual(b.handshakeHash, hex(v.handshake_hash));
  assert.deepEqual(a.sendKey, b.receiveKey);
  assert.deepEqual(a.receiveKey, b.sendKey);
  assert.equal(init.split(), null);
  assert.equal(resp.writeMessage(), null);
  const iSend: NoiseCipherState = new NoiseCipherState(a.sendKey);
  const iReceive: NoiseCipherState = new NoiseCipherState(a.receiveKey);
  const rSend: NoiseCipherState = new NoiseCipherState(b.sendKey);
  const rReceive: NoiseCipherState = new NoiseCipherState(b.receiveKey);
  for (let i: number = 2; i < v.messages.length; i++) {
    const sender: NoiseCipherState = i % 2 === 0 ? iSend : rSend;
    const receiver: NoiseCipherState = i % 2 === 0 ? rReceive : iReceive;
    const ciphertext: Buffer | null = sender.encrypt(hex(v.messages[i].payload));
    assert.deepEqual(ciphertext, hex(v.messages[i].ciphertext));
    assert.deepEqual(receiver.decrypt(ciphertext!), hex(v.messages[i].payload));
  }
});

test("wrong static keys and prologue prevent authentication", (): void => {
  for (const overrides of [
    { init: { remoteStatic: generateX25519KeyPair().publicKey }, resp: {} },
    { init: {}, resp: { remoteStatic: generateX25519KeyPair().publicKey } },
    { init: {}, resp: { prologue: Buffer.from("wrong") } },
  ]) {
    const { init, resp }: { init: NoiseKKHandshake; resp: NoiseKKHandshake; } = pair(overrides.init, overrides.resp);
    const hello: Buffer | null = init.writeMessage();
    assert.ok(hello);
    assert.equal(resp.readMessage(hello), null);
    assert.equal(resp.writeMessage(), null);
    assert.equal(resp.split(), null);
  }
});

test("generated keys and empty handshake payloads interoperate", (): void => {
  const initiatorKeys: { privateKey: KeyObject; publicKey: KeyObject; } = generateX25519KeyPair();
  const responderKeys: { privateKey: KeyObject; publicKey: KeyObject; } = generateX25519KeyPair();
  const init: NoiseKKHandshake = new NoiseKKHandshake({
    role: "initiator", localStatic: initiatorKeys.privateKey, remoteStatic: responderKeys.publicKey,
  });
  const resp: NoiseKKHandshake = new NoiseKKHandshake({
    role: "responder", localStatic: responderKeys.privateKey, remoteStatic: initiatorKeys.publicKey,
  });
  assert.deepEqual(resp.readMessage(init.writeMessage()!), Buffer.alloc(0));
  assert.deepEqual(init.readMessage(resp.writeMessage()!), Buffer.alloc(0));
  const initiator: NoiseKKSplit = init.split()!;
  const responder: NoiseKKSplit = resp.split()!;
  assert.deepEqual(initiator.handshakeHash, responder.handshakeHash);
  assert.deepEqual(initiator.sendKey, responder.receiveKey);
  assert.deepEqual(initiator.receiveKey, responder.sendKey);
});

test("tampering with either handshake message fails closed", (): void => {
  for (const which of [0, 1]) {
    const { init, resp }: { init: NoiseKKHandshake; resp: NoiseKKHandshake; } = pair();
    const hello: Buffer = init.writeMessage()!;
    if (which === 0) hello[hello.length - 1] ^= 1;
    const result: Buffer | null = resp.readMessage(hello);
    if (which === 0) {
      assert.equal(result, null);
      assert.equal(resp.readMessage(hello), null);
    } else {
      assert.deepEqual(result, Buffer.alloc(0));
      const reply: Buffer = resp.writeMessage()!;
      reply[reply.length - 1] ^= 1;
      assert.equal(init.readMessage(reply), null);
      assert.equal(init.split(), null);
    }
  }
});

test("hostile and non-X25519 peer keys never throw", (): void => {
  const invalidPublic: KeyObject = generateKeyPairSync("ed25519").publicKey;
  for (const remoteStatic of [Buffer.alloc(32), Buffer.alloc(31), invalidPublic]) {
    const { init }: { init: NoiseKKHandshake; resp: NoiseKKHandshake; } = pair({ remoteStatic });
    assert.doesNotThrow((): void => assert.equal(init.writeMessage(), null));
    assert.equal(init.split(), null);
  }
  assert.equal(x25519PublicKeyFromRaw(Buffer.alloc(31)), null);
  for (const message of [Buffer.alloc(48), Buffer.alloc(47), Buffer.alloc(65536)]) {
    const { resp }: { init: NoiseKKHandshake; resp: NoiseKKHandshake; } = pair();
    assert.doesNotThrow((): void => assert.equal(resp.readMessage(message), null));
    assert.equal(resp.split(), null);
  }
  const { init, resp }: { init: NoiseKKHandshake; resp: NoiseKKHandshake; } = pair();
  assert.deepEqual(resp.readMessage(init.writeMessage()!), Buffer.alloc(0));
  assert.doesNotThrow((): void => assert.equal(init.readMessage(Buffer.alloc(48)), null));
  assert.equal(init.split(), null);
});

test("provisioning rolls back a new private key if the public file exists", (): void => {
  const name: string = `test-${randomUUID()}`;
  const privatePath: string = `keys/${name}.private.pem`;
  const publicPath: string = `keys/${name}.public.pem`;
  try {
    // The provisioning test above creates keys/; creating it here also permits isolated runs.
    const setup: SpawnSyncReturns<string> = spawnSync(process.execPath, ["scripts/provision-keys.ts", name], { encoding: "utf8" });
    assert.equal(setup.status, 0, setup.stderr);
    rmSync(privatePath);
    writeFileSync(publicPath, "existing public file");
    const result: SpawnSyncReturns<string> = spawnSync(process.execPath, ["scripts/provision-keys.ts", name], { encoding: "utf8" });
    assert.notEqual(result.status, 0);
    assert.equal(existsSync(privatePath), false);
    assert.equal(readFileSync(publicPath, "utf8"), "existing public file");
  } finally {
    if (existsSync(privatePath)) rmSync(privatePath);
    if (existsSync(publicPath)) rmSync(publicPath);
  }
});

test("transport authenticates AAD and ciphertext without advancing on failure", (): void => {
  const key: Buffer = Buffer.alloc(32, 7);
  const send: NoiseCipherState = new NoiseCipherState(key);
  const receive: NoiseCipherState = new NoiseCipherState(key);
  const ciphertext: Buffer = send.encrypt(Buffer.from("secret"), Buffer.from("header"))!;
  const tampered: Buffer = Buffer.from(ciphertext);
  tampered[0] ^= 1;
  assert.equal(receive.decrypt(tampered, Buffer.from("header")), null);
  assert.equal(receive.decrypt(ciphertext, Buffer.from("wrong")), null);
  assert.deepEqual(receive.decrypt(ciphertext, Buffer.from("header")), Buffer.from("secret"));
  assert.equal(receive.decrypt(ciphertext, Buffer.from("header")), null);
  assert.equal(receive.decrypt(Buffer.alloc(15)), null);
  assert.equal(send.encrypt(Buffer.alloc(65520)), null);
});

test("provisioned keys are private, loadable, and never printed", (): void => {
  const name: string = `test-${randomUUID()}`;
  const privatePath: string = `keys/${name}.private.pem`;
  const publicPath: string = `keys/${name}.public.pem`;
  try {
    const result: SpawnSyncReturns<string> = spawnSync(process.execPath, ["scripts/provision-keys.ts", name], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    const privatePem: string = readFileSync(privatePath, "utf8");
    assert.equal(statSync(privatePath).mode & 0o777, 0o600);
    assert.ok(!result.stdout.includes(privatePem) && !result.stderr.includes(privatePem));
    const privateKey: KeyObject = loadX25519PrivateKey(privatePath);
    const publicKey: KeyObject = loadX25519PublicKey(publicPath);
    assert.deepEqual(x25519PublicKeyRaw(privateKey), x25519PublicKeyRaw(publicKey));
    const second: SpawnSyncReturns<string> = spawnSync(process.execPath, ["scripts/provision-keys.ts", name], { encoding: "utf8" });
    assert.notEqual(second.status, 0);
    assert.equal(readFileSync(privatePath, "utf8"), privatePem);
  } finally {
    if (existsSync(privatePath)) rmSync(privatePath);
    if (existsSync(publicPath)) rmSync(publicPath);
  }
});
