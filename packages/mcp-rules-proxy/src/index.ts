import { readFileSync } from "node:fs";

export { hasPolicy, PolicyInvalid, Rules, verifyLog, type Limits, type PolicyPublic } from "./engine.js";
export { FrontRunning } from "./files.js";
export { runProxy, type Upstream } from "./proxy.js";
export { loadKey, newKey } from "./seal.js";

/** Load the bundled generic example manifest (examples/sample-manifest.json). */
export const loadSampleManifest = (): unknown =>
  JSON.parse(readFileSync(new URL("../../examples/sample-manifest.json", import.meta.url), "utf8"));
