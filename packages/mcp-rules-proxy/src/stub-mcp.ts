// A stand-in for upstream-mcp with the same tool schemas (examples/sample-tools.json). It records every
// request it receives to STUB_LOG, answers spends with a fake "landed" (no chain, no keys), and for repay and lend
// asks the rules layer `mcp-rules/confirm` with a resolved amount first, the way the real MCP does. A lend answers
// with a lock id; STUB_LEND_FAIL and STUB_OPEN_FAIL make that call fail naming its lock or loan. STUB_ANSWERS maps a
// tool name to `{ body, isError, meta }`, the answer that tool gives in place of "landed".
// It reports whether it got the note key on fd 3 (size only, never the bytes).
import { appendFileSync, readFileSync, fstatSync } from "node:fs";
import { createInterface } from "node:readline";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const HERE = dirname(fileURLToPath(import.meta.url));
const tools = JSON.parse(
  readFileSync(join(HERE, "..", "..", "examples", "sample-tools.json"), "utf8"),
).tools;
const LOG = process.env.STUB_LOG!;
let keyBytes = -1;
if (process.env.MCP_SECRET_KEY_FD) {
  try {
    keyBytes = fstatSync(Number(process.env.MCP_SECRET_KEY_FD)).size;
  } catch {}
}
const send = (o: unknown) => process.stdout.write(JSON.stringify(o) + "\n");
const scripted: Record<string, { body: unknown; isError?: boolean; meta?: unknown }> = JSON.parse(
  process.env.STUB_ANSWERS ?? "{}",
);
let n = 0,
  pending = new Map<number, (r: any) => void>();
createInterface({ input: process.stdin }).on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.id !== undefined && !msg.method && pending.has(msg.id)) {
    pending.get(msg.id)!(msg.result);
    pending.delete(msg.id);
    return;
  }
  appendFileSync(
    LOG,
    JSON.stringify({
      method: msg.method,
      name: msg.params?.name,
      args: msg.params?.arguments ? Object.keys(msg.params.arguments) : undefined,
      keyBytes,
      rules: process.env.MCP_RULES_PROXY,
      keyPathInEnv: Object.entries(process.env).some(
        ([k, v]) => /KEY_FILE/.test(k) || String(v).includes("throwaway-note.key"),
      ),
    }) + "\n",
  );
  if (msg.method === "initialize")
    return send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: "2025-06-18",
        serverInfo: { name: "stub-mcp", version: "0" },
        capabilities: { tools: {} },
      },
    });
  if (msg.method === "tools/list") return send({ jsonrpc: "2.0", id: msg.id, result: { tools } });
  if (msg.method === "tools/call") {
    const name = msg.params.name;
    // Like the real server (`upstream-mcp/src/protocol.ts` `serve`), a call with no id or a null one is not answered.
    const reply = (text: unknown, isError: boolean, meta?: unknown) =>
      (msg.id ?? null) !== null &&
      send({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          isError,
          content: [{ type: "text", text: JSON.stringify(text) }],
          ...(meta === undefined ? {} : { _meta: meta }),
        },
      });
    const answer = (text: unknown, isError = false) => {
      const s = isError ? undefined : scripted[name];
      return s ? reply(s.body, s.isError ?? false, s.meta) : reply(text, isError);
    };
    if (name === "lending_open") {
      const loan = "h_stub" + (++n).toString(16).padStart(10, "0");
      if (process.env.STUB_OPEN_FAIL) return answer({ code: "RELAY_OUTCOME_UNKNOWN", loan }, true);
      return answer({ loan, outcome: "landed", digest: "STUB", ticket: "t_" + "0".repeat(32) });
    }
    if (name === "lending_repay" || name === "lending_lend") {
      const id = 9000 + ++n;
      const lend = name === "lending_lend";
      const lock = lend ? { lock: "k_" + n.toString(16).padStart(16, "0") } : {};
      const done = () =>
        lend && process.env.STUB_LEND_FAIL
          ? answer({ code: "RELAY_OUTCOME_UNKNOWN", ...lock }, true)
          : answer({ ...lock, outcome: "landed", digest: "STUB" });
      pending.set(id, (r) =>
        r?.admit ? done() : answer({ code: "RULES_REFUSED", reason: r?.reason }, true),
      );
      return send({
        jsonrpc: "2.0",
        id,
        method: "mcp-rules/confirm",
        params: {
          requestId: msg.params._meta?.["mcp-rules/requestId"],
          tool: name,
          coin: process.env.STUB_REPAY_COIN ?? "usdc",
          base: (lend ? process.env.STUB_LEND_BASE : process.env.STUB_REPAY_BASE) ?? "1050000",
        },
      });
    }
    return answer({ outcome: "landed", digest: "STUB", tool: name });
  }
  if (msg.id !== undefined)
    send({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "method not found" } });
});
