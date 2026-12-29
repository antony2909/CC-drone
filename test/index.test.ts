import assert from "node:assert/strict";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { test } from "node:test";
import { DroneLink, Station, encodePacket, runDemo } from "../src/index.ts";

test("entry point exports APIs without starting the simulation", (): void => {
  assert.equal(typeof Station, "function");
  assert.equal(typeof DroneLink, "function");
  assert.equal(typeof encodePacket, "function");
  assert.equal(typeof runDemo, "function");
  const result: SpawnSyncReturns<string> = spawnSync(process.execPath, [
    "--input-type=module", "-e", 'await import("./src/index.ts"); console.log("imported")',
  ], { cwd: process.cwd(), encoding: "utf8", timeout: 10_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), "imported");
});

test("entry point runs a finite three-drone simulation", { timeout: 20_000 }, (): void => {
  const result: SpawnSyncReturns<string> = spawnSync(process.execPath, ["src/index.ts"], {
    cwd: process.cwd(), encoding: "utf8", timeout: 15_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  for (let id: number = 1; id <= 3; id++) {
    assert.match(result.stdout, new RegExp(`Telemetry received from drone ${id}`));
  }
  assert.match(result.stdout, /Drone 1 entered HOLD/);
  assert.match(result.stdout, /Command acknowledged by drone 1/);
  assert.match(result.stdout, /Simulation complete/);
});
