#!/usr/bin/env node
// mcp-rules-proxy CLI. init: create local key + sealed policy. proxy: enforce policy in front of an MCP stdio server.
// `proxy` has no switch: it enforces the policy in RULES_STATE, and with no policy there it refuses to start.
import { readFileSync, existsSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { hasPolicy, PolicyInvalid, Rules, verifyLog } from "./engine.js";
import { FrontRunning } from "./files.js";
import { newKey, loadKey } from "./seal.js";
import { runProxy } from "./proxy.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const manifestPath = process.env.RULES_MANIFEST ?? join(HERE, "..", "..", "examples", "sample-manifest.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const [cmd, ...rest] = process.argv.slice(2);
const dir = process.env.RULES_STATE ?? join(HERE, "..", "state");
const keyPath = process.env.RULES_KEY ?? join(dir, "..", "rules-owner.key");
const USAGE =
  "usage: mcp-rules-proxy init [spec.json] < limits.json | proxy -- <mcp cmd...> | revoke | verify-log [log]";
const helpAsked = [cmd, ...rest].some((word) => word === "--help" || word === "-h");

/** No default log yet is a log of no entries; a log the caller named must be there. Every answer is one JSON line. */
function verifyLogAt(named: string | undefined): ReturnType<typeof verifyLog> | { ok: false; error: string } {
  try {
    return verifyLog(readFileSync(named ?? join(dir, "decisions.log.jsonl"), "utf8"));
  } catch (err) {
    const missing = (err as NodeJS.ErrnoException).code === "ENOENT";
    if (missing && named === undefined) return verifyLog("");
    return { ok: false, error: missing ? "LOG_NOT_FOUND" : "LOG_UNREADABLE" };
  }
}

if (helpAsked) {
  console.log(USAGE);
} else if (cmd === "init") {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!existsSync(keyPath)) newKey(keyPath);
  const r = new Rules(dir, loadKey(keyPath), manifest);
  const spec = JSON.parse(
    readFileSync(rest[0] ?? join(HERE, "..", "..", "examples", "sample-policy.json"), "utf8"),
  );
  let fp: string;
  try {
    fp = r.writePolicy(spec.public, JSON.parse(readFileSync(0, "utf8")));
  } catch (err) {
    if (!(err instanceof PolicyInvalid)) throw err;
    console.error(`rules: ${err.message}; no policy was written`);
    process.exit(1);
  }
  const unlisted = spec.public.allowTools.filter((t: string) => !Object.hasOwn(manifest.tools, t));
  if (unlisted.length)
    console.error(
      `rules: warning: allowTools names ${unlisted.join(", ")}, not in the manifest: refused UNLISTED_TOOL`,
    );
  console.error(`policy v${spec.public.policyVersion} written (limits sealed), fingerprint ${fp}`);
} else if (cmd === "proxy") {
  // usage: proxy -- <upstream cmd> [args...]   (upstream env = this env minus RULES_*; cwd = UPSTREAM_CWD)
  const i = rest.indexOf("--");
  const [ucmd, ...uargs] = rest.slice(i + 1);
  const env = Object.fromEntries(
    Object.entries(process.env).filter(
      ([k]) => !k.startsWith("RULES_") && k !== "MCP_RULES_PROXY" && k !== "UPSTREAM_CWD",
    ),
  );
  if (!hasPolicy(dir)) {
    console.error("rules: RULES_STATE holds no policy; run init first");
    process.exit(1);
  }
  try {
    runProxy(new Rules(dir, loadKey(keyPath), manifest), manifest, {
      cmd: ucmd,
      args: uargs,
      cwd: process.env.UPSTREAM_CWD,
      env,
      noteKeyFile: process.env.RULES_NOTE_KEY_FILE,
    });
  } catch (err) {
    if (!(err instanceof FrontRunning)) throw err;
    console.error(`rules: ${err.message}`);
    process.exit(1);
  }
} else if (cmd === "revoke") {
  new Rules(dir, loadKey(keyPath), manifest).revoke();
} else if (cmd === "verify-log") {
  const verdict = verifyLogAt(rest[0]);
  console.log(JSON.stringify(verdict));
  if ("error" in verdict) process.exit(1);
} else {
  console.log(USAGE);
}
