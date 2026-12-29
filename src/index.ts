import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { runDemo } from "./simulator/demo.ts";

export * from "./c2/station.ts";
export * from "./crypto/handshake.ts";
export * from "./crypto/keys.ts";
export * from "./crypto/noise.ts";
export * from "./crypto/session.ts";
export * from "./protocol/layout.ts";
export * from "./protocol/packet.ts";
export * from "./simulator/demo.ts";
export * from "./workers/messages.ts";

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  runDemo().catch((error: unknown): void => {
    console.error("Simulation failed:", error);
    process.exitCode = 1;
  });
}
