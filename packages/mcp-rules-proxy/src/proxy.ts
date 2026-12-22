// The rules proxy: speaks MCP JSON-RPC on stdio to the agent and forwards ONLY admitted tools/call requests to the
// upstream MCP child process. A refused call never reaches the child. Every other request passes through under an id
// of the proxy's own.
// The child may ask back `mcp-rules/confirm` (the in-MCP confirm hook) before it spends an amount the proxy could
// not see in the arguments; the proxy answers from the same engine.
import { spawn, type ChildProcess } from "node:child_process";
import { openSync, statSync } from "node:fs";
import { dirname } from "node:path";
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import type { Rules } from "./engine.js";

export type Upstream = {
  cmd: string;
  args: string[];
  cwd?: string;
  env: NodeJS.ProcessEnv;
  noteKeyFile?: string;
};

/** Marker on a failed upstream call indicating no action was submitted. */
const UNSENT = "mcp-rules/unsent";

/** Takes the MCP's mark off its answer, so the agent reads what it would with no rules; true when it was set. */
function takeUnsent(result: any): boolean {
  const meta = result?._meta;
  if (typeof meta !== "object" || meta === null || !(UNSENT in meta)) return false;
  const unsent = result.isError === true && meta[UNSENT] === true;
  delete meta[UNSENT];
  if (Object.keys(meta).length === 0) delete result._meta;
  return unsent;
}

/** The note key goes to the child as an inherited fd 3, never as a path or an env value the agent could read. */
function keyFd(path: string): number {
  const st = statSync(path),
    dst = statSync(dirname(path));
  if ((st.mode & 0o077) !== 0) throw new Error("note key file must be mode 600");
  if ((dst.mode & 0o077) !== 0) throw new Error("note key folder must be mode 700");
  return openSync(path, "r");
}

/** A request sent on: the agent's id for it and, for an admitted call, its requestId and the answer field `opens` names. */
type Forwarded = { id: unknown; requestId?: string; opens?: string };

function opened(rules: Rules, requestId: string, field: string, result: any) {
  try {
    const r = JSON.parse(result?.content?.[0]?.text ?? "{}");
    // A failed lend names the lock its transfer may still land (lock naming), so the lender
    // must be able to read and reclaim it.
    if (typeof r[field] === "string" && (field === "lock" || !result?.isError))
      rules.noteOpened(requestId, r[field]);
  } catch {}
}

export function runProxy(
  rules: Rules,
  manifest: any,
  up: Upstream,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
  onExit: (c: number) => void = (c) => process.exit(c),
) {
  rules.hold();
  const session = randomUUID();
  const stdio: any[] = ["pipe", "pipe", "inherit"];
  const env = { ...up.env };
  // MCP_RULES_PROXY is this front's mark on the server it starts, never an operator's switch: without it the MCP never
  // asks `mcp-rules/confirm`. Review r1 F2: set whenever the proxy runs, so an MCP that did not get the note key on
  // fd 3 refuses to start.
  env.MCP_RULES_PROXY = "1";
  if (up.noteKeyFile) {
    stdio.push(keyFd(up.noteKeyFile));
    env.MCP_SECRET_KEY_FD = "3";
  }
  const child: ChildProcess = spawn(up.cmd, up.args, { cwd: up.cwd, env, stdio });
  const toChild = (o: unknown) => child.stdin!.write(JSON.stringify(o) + "\n");
  const toAgent = (o: unknown) => output.write(JSON.stringify(o) + "\n");
  // Review round 1 H1: the MCP answered a ping under a running call's id, and that answer settled the call. Every
  // request now reaches the MCP under an id only this front makes, so its answer settles that one request.
  const forwarded = new Map<number, Forwarded>();
  let made = 0;
  const forward = (msg: any, call: Omit<Forwarded, "id"> = {}) => {
    // The MCP answers no request whose id is absent or null (JSON-RPC stdio server), so none is held.
    if ((msg.id ?? null) === null) return toChild(msg);
    forwarded.set(++made, { id: msg.id, ...call });
    toChild({ ...msg, id: made });
  };
  createInterface({ input: child.stdout! }).on("line", (line) => {
    let msg: any;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    if (msg.method === "mcp-rules/confirm" && msg.id !== undefined) {
      const d = rules.confirm(msg.params ?? {});
      return toChild({
        jsonrpc: "2.0",
        id: msg.id,
        result: { admit: d.admit, reason: d.reason, policyVersion: d.policyVersion },
      });
    }
    if (msg.id !== undefined && msg.result?.tools && Array.isArray(msg.result.tools)) {
      const dropped = msg.result.tools.filter((t: any) => !manifest.tools[t.name]).map((t: any) => t.name);
      if (dropped.length)
        process.stderr.write(`rules: dropped unlisted upstream tools ${dropped.join(",")}\n`);
      msg.result.tools = msg.result.tools.filter((t: any) => manifest.tools[t.name]);
    }
    const unsent = takeUnsent(msg.result);
    if (typeof msg.method !== "string" && (msg.id ?? null) !== null) {
      const from = forwarded.get(msg.id);
      if (!from) return void process.stderr.write("rules: dropped an answer to no request of this front\n");
      forwarded.delete(msg.id);
      if (from.opens) opened(rules, from.requestId!, from.opens, msg.result);
      if (from.requestId) rules.answered(from.requestId, unsent);
      msg.id = from.id;
    }
    toAgent(msg);
  });
  child.on("exit", (code) => onExit(code ?? 1));
  const rl = createInterface({ input });
  rl.on("line", (line) => {
    let msg: any;
    try {
      msg = JSON.parse(line);
    } catch {
      return toAgent({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
    }
    // Review r1 F1: a line with no method is a JSON-RPC response. The MCP asks the agent nothing, so the only
    // response it waits for is the proxy's own answer to `mcp-rules/confirm`; an agent's is never forwarded.
    if (typeof msg?.method !== "string")
      return void process.stderr.write("rules: dropped a response from the agent\n");
    if (msg.method !== "tools/call") return forward(msg);
    const requestId = msg.params?._meta?.requestId ?? `${session}:${msg.id}`;
    const d = rules.evaluate({ requestId, tool: msg.params?.name, args: msg.params?.arguments ?? {} });
    if (!d.admit)
      return toAgent({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                code: "RULES_REFUSED",
                reason: d.reason,
                policyVersion: d.policyVersion,
              }),
            },
          ],
        },
      });
    const fwd = {
      ...msg,
      params: { ...msg.params, _meta: { ...(msg.params._meta ?? {}), "mcp-rules/requestId": requestId } },
    };
    forward(fwd, { requestId, opens: manifest.tools[msg.params.name]?.opens });
  });
  rl.on("close", () => child.stdin!.end());
  return child;
}
