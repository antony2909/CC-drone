import { mkdirSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { generateX25519KeyPair } from "../src/crypto/keys.ts";

const names = process.argv.slice(2);
if (names.length === 0) names.push("station", "drone");
if (new Set(names).size !== names.length || names.some((name: string): boolean => !/^[a-zA-Z0-9_-]+$/.test(name))) {
  console.error("Usage: npm run provision-keys -- [unique key names]");
  process.exitCode = 1;
} else {
  try {
    mkdirSync("keys", { recursive: true, mode: 0o700 });
    for (const name of names) {
      const { privateKey, publicKey } = generateX25519KeyPair();
      const privatePath = join("keys", `${name}.private.pem`);
      writeFileSync(privatePath, privateKey.export({ format: "pem", type: "pkcs8" }), {
        flag: "wx",
        mode: 0o600,
      });
      try {
        writeFileSync(join("keys", `${name}.public.pem`), publicKey.export({ format: "pem", type: "spki" }), {
          flag: "wx",
          mode: 0o644,
        });
      } catch (error) {
        unlinkSync(privatePath);
        throw error;
      }
      console.log(`Provisioned ${name}`);
    }
  } catch {
    console.error("Key provisioning failed; existing files are never overwritten.");
    process.exitCode = 1;
  }
}
