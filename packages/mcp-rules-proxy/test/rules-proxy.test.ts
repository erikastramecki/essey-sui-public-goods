import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import {
  FrontRunning,
  hasPolicy,
  loadKey,
  loadSampleManifest,
  newKey,
  Rules,
  verifyLog,
  type Limits,
  type PolicyPublic,
} from "../src/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const MANIFEST = loadSampleManifest() as any;
const SAMPLE_POLICY = JSON.parse(readFileSync(join(ROOT, "examples", "sample-policy.json"), "utf8")).public as Omit<
  PolicyPublic,
  "sealedLimits" | "salt"
>;

// Base units: sui has 9 decimals (1e9), usdc has 6 decimals (1e6).
const LIMITS: Limits = {
  perAction: {
    sui: "2000000000", // 2 SUI
    usdc: "100000000", // 100 USDC
  },
  perWindow: {
    sui: "5000000000", // 5 SUI
    usdc: "250000000", // 250 USDC
  },
  borrowPerAction: {
    usdc: "50000000", // 50 USDC
    sui: "5000000000",
  },
  maxRateBps: "1500",
  maxTermMs: String(30 * 86_400_000),
};

function freshDir() {
  return mkdtempSync(join(tmpdir(), "mcp-rules-proxy-test-"));
}

test("seals limits, enforces read/spend/borrow/rate/counterparty rules, and verifies hash-chained audit log", () => {
  const dir = freshDir();
  try {
    const keyPath = join(dir, "owner.key");
    newKey(keyPath);
    const key = loadKey(keyPath);
    const stateDir = join(dir, "state");
    assert.equal(hasPolicy(stateDir), false);

    const rules = new Rules(stateDir, key, MANIFEST);
    writeFileSync(join(stateDir, "counterparties.json"), JSON.stringify({ entries: { alice: ["0xalice"], bob: ["0xbob"] } }));
    const fp = rules.writePolicy(SAMPLE_POLICY, LIMITS);
    assert.equal(hasPolicy(stateDir), true);
    assert.equal(fp.length, 64);

    // Read tool passes without consuming rate budget
    const readRes = rules.evaluate({ requestId: "r1", tool: "wallet_balance", args: {} });
    assert.equal(readRes.admit, true);
    assert.equal(readRes.reason, "ADMIT");

    // Unlisted tool is refused
    const unlisted = rules.evaluate({ requestId: "r2", tool: "unknown_tool", args: {} });
    assert.equal(unlisted.admit, false);
    assert.equal(unlisted.reason, "UNLISTED_TOOL");

    // Disallowed tool (keeper-only, not in allowTools) is refused
    const disallowed = rules.evaluate({ requestId: "r3", tool: "lending_liquidate", args: { loan: "loan-1" } });
    assert.equal(disallowed.admit, false);
    assert.equal(disallowed.reason, "TOOL_NOT_ALLOWED");

    // Counterparty not in allowlist is refused
    const badCp = rules.evaluate({
      requestId: "r4",
      tool: "wallet_transfer",
      args: { coin: "sui", amount: "1", to: "0xmallory" },
    });
    assert.equal(badCp.admit, false);
    assert.equal(badCp.reason, "COUNTERPARTY_NOT_ALLOWED");

    // Optional counterparty omitted under allowlist mode is refused
    const missingCp = rules.evaluate({
      requestId: "r5",
      tool: "wallet_withdraw",
      args: { coin: "sui", amount: "1" },
    });
    assert.equal(missingCp.admit, false);
    assert.equal(missingCp.reason, "COUNTERPARTY_NOT_ALLOWED");

    // Allowed transfer within perAction cap (1.5 <= 2 SUI) succeeds
    const tx1 = rules.evaluate({
      requestId: "r6",
      tool: "wallet_transfer",
      args: { coin: "sui", amount: "1.5", to: "0xalice" },
    });
    assert.equal(tx1.admit, true);
    assert.equal(tx1.reason, "ADMIT");

    // Replay of same requestId is refused
    const replay = rules.evaluate({
      requestId: "r6",
      tool: "wallet_transfer",
      args: { coin: "sui", amount: "1.5", to: "0xalice" },
    });
    assert.equal(replay.admit, false);
    assert.equal(replay.reason, "REPLAY");

    // Over perAction cap (3 > 2 SUI) is refused
    const overAct = rules.evaluate({
      requestId: "r7",
      tool: "wallet_transfer",
      args: { coin: "sui", amount: "3", to: "0xalice" },
    });
    assert.equal(overAct.admit, false);
    assert.equal(overAct.reason, "OVER_ACTION_CAP");

    // Loan open checks rateBps ceiling
    const badRate = rules.evaluate({
      requestId: "r8",
      tool: "lending_open",
      args: {
        market: "sui/usdc",
        collAmt: "1",
        principal: "20",
        maxRateBps: 2000,
        termMs: 86_400_000,
      },
    });
    assert.equal(badRate.admit, false);
    assert.equal(badRate.reason, "RATE_ABOVE_CEILING");

    // Valid loan open succeeds
    const goodLoan = rules.evaluate({
      requestId: "r9",
      tool: "lending_open",
      args: {
        market: "sui/usdc",
        collAmt: "1",
        principal: "20",
        maxRateBps: 1000,
        termMs: 86_400_000,
      },
    });
    assert.equal(goodLoan.admit, true);

    // Revocation blocks all subsequent calls
    rules.revoke();
    const afterRevoke = rules.evaluate({
      requestId: "r10",
      tool: "wallet_transfer",
      args: { coin: "sui", amount: "0.1", to: "0xalice" },
    });
    assert.equal(afterRevoke.admit, false);
    assert.equal(afterRevoke.reason, "MANDATE_REVOKED");

    // Hash-chained audit log verifies cleanly and detects tampering
    const logText = readFileSync(join(stateDir, "decisions.log.jsonl"), "utf8");
    const verified = verifyLog(logText);
    assert.equal(verified.ok, true);
    assert.ok(verified.entries >= 10);

    const tampered = logText.replace("OVER_ACTION_CAP", "TAMPERED_CODE");
    assert.equal(verifyLog(tampered).ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("stdio proxy enforces policy before upstream MCP child and handles mcp-rules/confirm", async () => {
  const dir = freshDir();
  try {
    const keyPath = join(dir, "owner.key");
    newKey(keyPath);
    const stateDir = join(dir, "state");
    const stubLog = join(dir, "stub.jsonl");
    const rules = new Rules(stateDir, loadKey(keyPath), MANIFEST);
    writeFileSync(join(stateDir, "counterparties.json"), JSON.stringify({ entries: { alice: ["0xalice"] } }));
    rules.writePolicy(SAMPLE_POLICY, LIMITS);

    const cliJs = join(ROOT, "dist", "src", "cli.js");
    const stubJs = join(ROOT, "dist", "src", "stub-mcp.js");

    const child = spawn(process.execPath, [cliJs, "proxy", "--", process.execPath, stubJs], {
      env: {
        ...process.env,
        RULES_STATE: stateDir,
        RULES_KEY: keyPath,
        STUB_LOG: stubLog,
        STUB_REPAY_COIN: "usdc",
        STUB_REPAY_BASE: "50000000", // 50 USDC (<= 100 USDC perAction cap)
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

    let buf = "";
    const waiters = new Map<number, (msg: any) => void>();

    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl: number;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (typeof msg.id === "number") {
          waiters.get(msg.id)?.(msg);
          waiters.delete(msg.id);
        }
      }
    });

    const rpc = (id: number, method: string, params?: any) =>
      new Promise<any>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`timeout waiting for id ${id}`)), 10_000);
        waiters.set(id, (msg) => {
          clearTimeout(timer);
          resolve(msg);
        });
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });

    try {
      const init = await rpc(1, "initialize", {});
      assert.equal(init.result.serverInfo.name, "stub-mcp");

      // Allowed transfer reaches upstream stub
      const okTx = await rpc(2, "tools/call", {
        name: "wallet_transfer",
        arguments: { coin: "sui", amount: "1", to: "0xalice" },
      });
      assert.equal(okTx.result.isError, false);

      // Over-cap transfer is refused by proxy and NEVER reaches upstream stub
      const refusedTx = await rpc(3, "tools/call", {
        name: "wallet_transfer",
        arguments: { coin: "sui", amount: "5", to: "0xalice" },
      });
      assert.equal(refusedTx.result.isError, true);
      assert.match(refusedTx.result.content[0].text, /OVER_ACTION_CAP/);

      // Open a loan so lending_repay is allowed on an owned loan, triggering mcp-rules/confirm
      const openLoan = await rpc(4, "tools/call", {
        name: "lending_open",
        arguments: { market: "sui/usdc", collAmt: "0.5", principal: "20", maxRateBps: 1000, termMs: 86_400_000 },
      });
      assert.equal(openLoan.result.isError, false);
      const loanId = JSON.parse(openLoan.result.content[0].text).loan;

      const repay = await rpc(5, "tools/call", {
        name: "lending_repay",
        arguments: { loan: loanId },
      });
      assert.equal(repay.result.isError, false);

      // Verify upstream stub never saw the refused 5 SUI transfer
      const stubCalls = readFileSync(stubLog, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      assert.equal(stubCalls.filter((c) => c.name === "wallet_transfer").length, 1);
      assert.equal(stubCalls.filter((c) => c.name === "lending_repay").length, 1);
    } finally {
      child.stdin.end();
      await new Promise<void>((r) => child.once("exit", () => r()));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("single-proxy lock prevents two proxies from sharing the same state directory", () => {
  const dir = freshDir();
  try {
    const keyPath = join(dir, "owner.key");
    newKey(keyPath);
    const stateDir = join(dir, "state");
    const r1 = new Rules(stateDir, loadKey(keyPath), MANIFEST);
    const r2 = new Rules(stateDir, loadKey(keyPath), MANIFEST);
    r1.hold();
    assert.throws(() => r2.hold(), FrontRunning);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
