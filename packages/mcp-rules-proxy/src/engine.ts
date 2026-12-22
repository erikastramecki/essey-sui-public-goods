// Manifest-driven propose-then-admit rules engine for MCP stdio servers:
// whole-coin amounts compared in base units, configured markets, collateral and borrow caps, rate and term ceilings,
// loans scoped to the ones this mandate opened, keeper tools off unless listed. Refusals name a reason and never a
// cap or total; the decision log holds a salted commitment to each proposal, never its arguments.
import { createHash, randomBytes } from "node:crypto";
import { existsSync, lstatSync, readFileSync, mkdirSync, chmodSync, truncateSync } from "node:fs";
import { join } from "node:path";
import { appendSynced, holdFront, replaceFile } from "./files.js";
import { seal, open } from "./seal.js";

export type Proposal = { requestId: string; tool: string; args: Record<string, unknown> };
export type Reason =
  | "ADMIT"
  | "UNLISTED_TOOL"
  | "TOOL_NOT_ALLOWED"
  | "MARKET_NOT_ALLOWED"
  | "OVER_ACTION_CAP"
  | "OVER_WINDOW_CAP"
  | "OVER_BORROW_CAP"
  | "RATE_ABOVE_CEILING"
  | "TERM_ABOVE_CEILING"
  | "RATE_LIMIT"
  | "COUNTERPARTY_NOT_ALLOWED"
  | "COUNTERPARTY_BOOK_UNREADABLE"
  | "LOAN_NOT_IN_MANDATE"
  | "RESOLVED_SPEND_NOT_ALLOWED"
  | "POLICY_EXPIRED"
  | "POLICY_INVALID"
  | "MANDATE_REVOKED"
  | "REPLAY"
  | "BAD_REQUEST";
export type Decision = { admit: boolean; reason: Reason; policyVersion: number; entryHash: string };
export type PolicyPublic = {
  policyVersion: number;
  mandateId: string;
  agent: string;
  expiresAt: string;
  allowTools: string[];
  allowMarkets: string[];
  loans: "own" | "any";
  loanActs: { resolved: "refuse" | "confirm" };
  rate: { windowMs: number; perTool: Record<string, number>; total: number };
  counterparties: { mode: "allowlist" | "any"; book?: string };
  sealedLimits: string;
  salt: string;
};
/** Sealed half, base units as decimal strings. Keys are coins (sui, usdsui). */
export type Limits = {
  perAction: Record<string, string>;
  perWindow: Record<string, string>;
  borrowPerAction?: Record<string, string>;
  maxRateBps?: string;
  maxTermMs?: string;
};
/** What one admitted call was counted for, each amount at its own clock reading, until the MCP answers the call. */
type Counted = { tool: string; at: number; spent: { coin: string; base: bigint; at: number }[] };
type State = {
  seen: string[];
  calls: { at: number; tool: string }[];
  spent: Record<string, { windowStart: number; total: string }>;
  loans: string[];
  pendingOpens: string[];
  revoked: boolean;
};

const sha = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
export const canonical = (x: unknown): string =>
  Array.isArray(x)
    ? `[${x.map(canonical).join(",")}]`
    : x && typeof x === "object"
      ? `{${Object.keys(x as object)
          .sort()
          .map((k) => JSON.stringify(k) + ":" + canonical((x as any)[k]))
          .join(",")}}`
      : JSON.stringify(x);
export const fingerprint = (p: PolicyPublic) => sha(p.salt + canonical({ ...p, sealedLimits: undefined }));

const WHOLE = /^(0|[1-9][0-9]{0,19})(\.[0-9]{1,30})?$/; // whole-coin decimal format
const INT = /^(0|[1-9][0-9]{0,19})$/;
/** Normalize coin names to lowercase canonical identifiers. */
const shownName = (key: string) =>
  key
    .split("/")
    .map((part) => (part === "tusdsui" ? "usdsui" : part))
    .join("/");
const NUMBER_ARGS = new Set(["maxRateBps", "termMs", "kWin"]);
/** Normalize loan-open arguments: canonical field names and decimal strings. */
function canonicalArgs(args: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...args };
  for (const key of ["coin", "market"])
    if (typeof out[key] === "string") out[key] = shownName(out[key] as string);
  for (const key of NUMBER_ARGS) if (typeof out[key] === "number") out[key] = String(out[key]);
  return out;
}
/** Whole coins to base units, or null when the text has more decimals than the coin or is not a number. */
export function toBase(text: unknown, decimals: number): bigint | null {
  if (typeof text !== "string" || !WHOLE.test(text)) return null;
  const [w, f = ""] = text.split(".");
  if (f.replace(/0+$/, "").length > decimals) return null;
  return BigInt(w) * 10n ** BigInt(decimals) + BigInt((f + "0".repeat(decimals)).slice(0, decimals) || "0");
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const count = (v: unknown) => Number.isSafeInteger(v) && (v as number) >= 0;
const strings = (v: unknown) => Array.isArray(v) && v.every((s) => typeof s === "string");
const amount = (v: unknown) => typeof v === "string" && INT.test(v);
const amounts = (v: unknown) => isRecord(v) && Object.values(v).every(amount);
const firstNot = (fields: [string, boolean][]) => fields.find(([, ok]) => !ok)?.[0];

/**
 * Review round 1 L3: an `expiresAt` that is no date never expired, a `rate` with no `total` admitted every call, and
 * nothing checked either half when it was written. The first malformed field of the public half, by name.
 */
function malformedPublic(p: unknown): string | undefined {
  if (!isRecord(p)) return "not an object";
  const [rate, acts, parties] = [p.rate, p.loanActs, p.counterparties].map((v) => (isRecord(v) ? v : {}));
  return firstNot([
    ["policyVersion", count(p.policyVersion)],
    ["mandateId", typeof p.mandateId === "string" && p.mandateId !== ""],
    ["agent", typeof p.agent === "string"],
    ["expiresAt", typeof p.expiresAt === "string" && Number.isFinite(Date.parse(p.expiresAt))],
    ["allowTools", strings(p.allowTools)],
    ["allowMarkets", strings(p.allowMarkets)],
    ["loans", p.loans === "own" || p.loans === "any"],
    ["loanActs.resolved", acts.resolved === "refuse" || acts.resolved === "confirm"],
    ["rate.windowMs", count(rate.windowMs) && rate.windowMs !== 0],
    ["rate.total", count(rate.total)],
    ["rate.perTool", isRecord(rate.perTool) && Object.values(rate.perTool).every(count)],
    ["counterparties.mode", parties.mode === "allowlist" || parties.mode === "any"],
    ["counterparties.book", parties.book === undefined || typeof parties.book === "string"],
  ]);
}

function malformedLimits(l: unknown): string | undefined {
  if (!isRecord(l)) return "limits";
  return firstNot([
    ["perAction", amounts(l.perAction)],
    ["perWindow", amounts(l.perWindow)],
    ["borrowPerAction", l.borrowPerAction === undefined || amounts(l.borrowPerAction)],
    ["maxRateBps", l.maxRateBps === undefined || amount(l.maxRateBps)],
    ["maxTermMs", l.maxTermMs === undefined || amount(l.maxTermMs)],
  ]);
}

export class PolicyInvalid extends Error {
  constructor(readonly field: string) {
    super(`the policy is malformed: ${field}`);
  }
}

/** No decision is logged for it: the log commits each entry to a policy, and there is none to commit to. */
const INVALID: Decision = { admit: false, reason: "POLICY_INVALID", policyVersion: 0, entryHash: "" };

const OWNER_REVOKE: Proposal = { requestId: "owner-revoke", tool: "rules_revoke", args: {} };

/**
 * The log's entries, less a last line a crash cut short. An entry is one append, so only the last can be cut, and
 * a cut one is no JSON.
 */
function logLines(text: string): { lines: string[]; whole: string } {
  const end = text.lastIndexOf("\n") + 1;
  let whole = text;
  try {
    if (end < text.length) JSON.parse(text.slice(end));
  } catch {
    whole = text.slice(0, end);
  }
  return { lines: whole.split("\n").filter(Boolean), whole };
}

/** The owner has set rules once `writePolicy` has written this file. */
export const hasPolicy = (stateDir: string) => existsSync(join(stateDir, "policy.json"));

export class Rules {
  private counted = new Map<string, Counted>();
  private front = false;
  constructor(
    private dir: string,
    private key: Uint8Array,
    private manifest: any,
    private now: () => number = Date.now,
  ) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
  }
  private path = (f: string) => join(this.dir, f);
  /** Throws `PolicyInvalid`, naming the field, unless the file holds a well-formed policy. */
  policy(): PolicyPublic {
    let p: any;
    try {
      p = JSON.parse(readFileSync(this.path("policy.json"), "utf8"));
    } catch {
      throw new PolicyInvalid("not readable JSON");
    }
    const field =
      malformedPublic(p) ??
      firstNot([
        ["sealedLimits", typeof p.sealedLimits === "string"],
        ["salt", typeof p.salt === "string"],
      ]);
    if (field) throw new PolicyInvalid(field);
    return p;
  }
  private limits(p: PolicyPublic): Limits {
    let limits: unknown;
    try {
      limits = open(this.key, p.sealedLimits, `${p.mandateId}|${p.policyVersion}`);
    } catch {
      throw new PolicyInvalid("sealedLimits");
    }
    const field = malformedLimits(limits);
    if (field) throw new PolicyInvalid(field);
    return limits as Limits;
  }
  /** Both halves as every call reads them. A malformed policy is named on stderr and nothing is read past it. */
  private held(): { p: PolicyPublic; L: Limits } | undefined {
    try {
      const p = this.policy();
      return { p, L: this.limits(p) };
    } catch (err) {
      if (!(err instanceof PolicyInvalid)) throw err;
      process.stderr.write(`rules: policy.json is malformed: ${err.field}\n`);
      return undefined;
    }
  }
  /**
   * Review round 1b M1: two processes each read `state.sealed`, changed it and wrote it back, so a front undid the
   * owner's revoke and two fronts lost each other's counts. One process, the front, now reads and writes the state
   * and the log: `runProxy` holds the folder before it starts the server, and `state`, which every write follows,
   * holds it too. Throws `FrontRunning` when another live process holds it.
   */
  hold() {
    if (!this.front) holdFront(this.dir);
    this.front = true;
  }
  /** Any file at the name revokes, readable or not: only its removal could undo the owner's revoke. */
  private ownerRevoked(): boolean {
    try {
      lstatSync(this.path("revoked.sealed"));
      return true;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code !== "ENOENT";
    }
  }
  /** The state every decision starts from. The owner's revoke is read here, and kept in the state and the log. */
  private state(p: PolicyPublic): State {
    this.hold();
    const f = this.path("state.sealed");
    const sealed = existsSync(f) ? open(this.key, readFileSync(f, "utf8"), `state|${p.mandateId}`) : {};
    const s: State = {
      seen: [],
      calls: [],
      spent: {},
      loans: [],
      pendingOpens: [],
      revoked: false,
      ...sealed,
    };
    if (s.revoked || !this.ownerRevoked()) return s;
    this.log(OWNER_REVOKE, false, "MANDATE_REVOKED", p);
    return { ...s, revoked: true };
  }
  private save(p: PolicyPublic, s: State) {
    replaceFile(this.path("state.sealed"), seal(this.key, s, `state|${p.mandateId}`));
  }
  /** Null when the policy names a book that is missing or is not `{ entries: { name: [address] } }`. */
  private book(p: PolicyPublic): Set<string> | null {
    if (p.counterparties.mode !== "allowlist" || !p.counterparties.book) return new Set();
    try {
      const b = JSON.parse(readFileSync(join(this.dir, p.counterparties.book), "utf8"));
      return new Set(Object.values<string[]>(b.entries).flat());
    } catch {
      return null;
    }
  }
  writePolicy(pub: Omit<PolicyPublic, "sealedLimits" | "salt">, limits: Limits) {
    const field = malformedPublic(pub) ?? malformedLimits(limits);
    if (field) throw new PolicyInvalid(field);
    const salt = randomBytes(16).toString("hex");
    const p: PolicyPublic = {
      ...pub,
      salt,
      sealedLimits: seal(this.key, limits, `${pub.mandateId}|${pub.policyVersion}`),
    };
    replaceFile(this.path("policy.json"), JSON.stringify(p, null, 2));
    return fingerprint(p);
  }
  /**
   * The owner's revoke is a file of its own, on disk before this returns. A front reads it before every decision
   * and never writes it, so no write of a running front can undo it.
   */
  revoke() {
    const p = this.policy();
    replaceFile(this.path("revoked.sealed"), seal(this.key, { revoked: true }, `revoked|${p.mandateId}`));
  }

  /**
   * The proxy reports the loan an admitted loan_open opened, or the lock an admitted loan_lend funded, so later loan
   * tools may name it.
   */
  noteOpened(requestId: string, loanId: string) {
    const p = this.held()?.p;
    if (!p) return;
    const s = this.state(p);
    if (
      s.pendingOpens.includes(requestId) &&
      /^[A-Za-z0-9_-]{1,64}$/.test(loanId) &&
      !s.loans.includes(loanId)
    )
      s.loans.push(loanId);
    s.pendingOpens = s.pendingOpens.filter((r) => r !== requestId);
    this.save(p, s);
  }

  /**
   * Run 7 L-4: the proxy reports the MCP's answer to an admitted call. `unsent` is the MCP's own mark that the
   * call failed with no send submitted (`mcp-rules/unsent`): the call then leaves the rate count and
   * every amount counted for it leaves its window. Any other answer keeps them.
   */
  answered(requestId: string, unsent: boolean) {
    const c = this.counted.get(requestId);
    this.counted.delete(requestId);
    const p = c && unsent ? this.held()?.p : undefined;
    if (!c || !p) return;
    const s = this.state(p);
    const i = s.calls.findIndex((x) => x.at === c.at && x.tool === c.tool);
    if (i >= 0) s.calls.splice(i, 1);
    for (const { coin, base, at } of c.spent) {
      const cur = s.spent[coin];
      // A window that began after this amount was counted never held it.
      if (cur && cur.windowStart <= at) cur.total = (BigInt(cur.total) - base).toString();
    }
    this.save(p, s);
  }

  evaluate(prop: Proposal): Decision {
    const held = this.held();
    if (!held) return INVALID;
    const { p, L } = held;
    const s = this.state(p);
    const t = this.now();
    const M = this.manifest;
    const refuse = (r: Reason) => this.decide(prop, false, r, p, s);
    if (
      !prop ||
      typeof prop.requestId !== "string" ||
      typeof prop.tool !== "string" ||
      !prop.args ||
      typeof prop.args !== "object" ||
      Array.isArray(prop.args)
    )
      return refuse("BAD_REQUEST");
    if (s.seen.includes(prop.requestId)) return refuse("REPLAY");
    s.seen.push(prop.requestId);
    if (s.revoked) return refuse("MANDATE_REVOKED");
    if (t > Date.parse(p.expiresAt)) return refuse("POLICY_EXPIRED");
    const m = M.tools[prop.tool];
    if (!m) return refuse("UNLISTED_TOOL");
    if (m.kind === "read") return this.decide(prop, true, "ADMIT", p, s);
    if (!p.allowTools.includes(prop.tool)) return refuse("TOOL_NOT_ALLOWED");
    const a = canonicalArgs(prop.args as Record<string, unknown>);
    // Shape first: every amount must parse in its coin; a market must be one of the record's markets.
    let coin: string | undefined,
      spend = 0n,
      borrowCoin: string | undefined,
      borrow = 0n;
    if (m.market) {
      const mk = a[m.market];
      if (typeof mk !== "string" || !M.markets.includes(mk)) return refuse("BAD_REQUEST");
      if (!p.allowMarkets.map(shownName).includes(mk)) return refuse("MARKET_NOT_ALLOWED");
      [coin, borrowCoin] = mk.split("/");
    } else if (m.coin) {
      // Review round 1b L2: read through `String()`, the coin ["sui"] passed here and failed unsent at the MCP, which
      // takes strings only, so each such call was counted and given back: a free reading of the per-action cap.
      const named = a[m.coin];
      // Review round 1 L2: `in` took "__proto__" and "constructor" for coins, and the front then threw in `toBase`.
      if (typeof named !== "string" || !Object.hasOwn(M.decimals, named)) return refuse("BAD_REQUEST");
      coin = named;
    }
    // WAVE-P3 P3.1: a withdraw with no recipient pays a fresh address of the agent's own; no allowlist names one.
    const party = m.counterparty ? a[m.counterparty] : undefined;
    const partyLeftOut = party === undefined && m.counterpartyOptional === true;
    if (m.counterparty && !partyLeftOut && typeof party !== "string") return refuse("BAD_REQUEST");
    if (m.spend) {
      const v = toBase(a[m.spend], M.decimals[coin!]);
      if (v === null || v === 0n) return refuse("BAD_REQUEST");
      spend = v;
    }
    if (m.borrow) {
      const v = toBase(a[m.borrow], M.decimals[borrowCoin!]);
      if (v === null || v === 0n) return refuse("BAD_REQUEST");
      borrow = v;
    }
    for (const f of [m.rateBps, m.termMs])
      if (f && (typeof a[f] !== "string" || !INT.test(a[f] as string))) return refuse("BAD_REQUEST");
    if (a.kWin !== undefined && (typeof a.kWin !== "string" || !INT.test(a.kWin))) return refuse("BAD_REQUEST");
    if (m.loan) {
      const id = a[m.loan];
      if (typeof id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) return refuse("BAD_REQUEST");
      if (p.loans === "own" && !s.loans.includes(id)) return refuse("LOAN_NOT_IN_MANDATE");
    }
    if (m.resolved && p.loanActs?.resolved === "refuse") return refuse("RESOLVED_SPEND_NOT_ALLOWED");
    s.calls = s.calls.filter((c) => t - c.at < p.rate.windowMs);
    const perTool = s.calls.filter((c) => c.tool === prop.tool).length;
    if (perTool >= (p.rate.perTool[prop.tool] ?? p.rate.total) || s.calls.length >= p.rate.total)
      return refuse("RATE_LIMIT");
    // Wave P1.4e: a refusal that reads a sealed limit or the counterparty book takes a rate slot like an admitted call,
    // so bisecting a u64 limit costs about 64 slots. It is never in `counted`, so `answered` never gives it back.
    const refuseCounted = (r: Reason) => {
      s.calls.push({ at: t, tool: prop.tool });
      return refuse(r);
    };
    if (m.counterparty && p.counterparties.mode === "allowlist") {
      const book = this.book(p);
      if (!book) return refuse("COUNTERPARTY_BOOK_UNREADABLE");
      if (partyLeftOut || !book.has(party as string)) return refuseCounted("COUNTERPARTY_NOT_ALLOWED");
    }
    if (m.rateBps && L.maxRateBps !== undefined && BigInt(a[m.rateBps] as string) > BigInt(L.maxRateBps))
      return refuseCounted("RATE_ABOVE_CEILING");
    if (m.termMs && L.maxTermMs !== undefined && BigInt(a[m.termMs] as string) > BigInt(L.maxTermMs))
      return refuseCounted("TERM_ABOVE_CEILING");
    if (m.borrow) {
      const cap = L.borrowPerAction?.[borrowCoin!];
      if (cap === undefined || borrow > BigInt(cap)) return refuseCounted("OVER_BORROW_CAP");
    }
    if (m.spend) {
      const cap = L.perAction[coin!],
        win = L.perWindow[coin!];
      if (cap === undefined || spend > BigInt(cap)) return refuseCounted("OVER_ACTION_CAP");
      const cur = s.spent[coin!];
      const live = cur && t - cur.windowStart < p.rate.windowMs;
      const used = live ? BigInt(cur.total) : 0n;
      if (win === undefined || used + spend > BigInt(win)) return refuseCounted("OVER_WINDOW_CAP");
      s.spent[coin!] = { windowStart: live ? cur.windowStart : t, total: (used + spend).toString() };
    }
    if (m.opens) s.pendingOpens.push(prop.requestId);
    s.calls.push({ at: t, tool: prop.tool });
    const spent = m.spend ? [{ coin: coin!, base: spend, at: t }] : [];
    this.counted.set(prop.requestId, { tool: prop.tool, at: t, spent });
    return this.decide(prop, true, "ADMIT", p, s);
  }

  /**
   * The in-MCP confirm hook (plumbing item 3): for a call whose spend the MCP resolves from its own record (repay)
   * or from an invite (lend), the MCP asks before proving, naming the coin and the base-unit amount it is
   * about to spend. The proposal it answers for must have been admitted first (same requestId).
   */
  confirm(c: { requestId: string; tool: string; coin: string; base: string }): Decision {
    const held = this.held();
    if (!held) return INVALID;
    const { p, L } = held;
    const s = this.state(p);
    const t = this.now();
    const prop = { requestId: `${c.requestId}#confirm`, tool: c.tool, args: { coin: c.coin, base: c.base } };
    const refuse = (r: Reason) => this.decide(prop, false, r, p, s);
    if (s.revoked) return refuse("MANDATE_REVOKED");
    if (t > Date.parse(p.expiresAt)) return refuse("POLICY_EXPIRED");
    if (!s.seen.includes(c.requestId) || s.seen.includes(prop.requestId)) return refuse("REPLAY");
    s.seen.push(prop.requestId);
    const coin = typeof c.coin === "string" ? shownName(c.coin) : c.coin;
    if (
      typeof coin !== "string" ||
      typeof c.base !== "string" ||
      !Object.hasOwn(this.manifest.decimals, coin) ||
      !/^[1-9][0-9]{0,19}$/.test(c.base)
    )
      return refuse("BAD_REQUEST");
    const spend = BigInt(c.base);
    const cap = L.perAction[coin],
      win = L.perWindow[coin];
    if (cap === undefined || spend > BigInt(cap)) return refuse("OVER_ACTION_CAP");
    const cur = s.spent[coin];
    const live = cur && t - cur.windowStart < p.rate.windowMs;
    const used = live ? BigInt(cur.total) : 0n;
    if (win === undefined || used + spend > BigInt(win)) return refuse("OVER_WINDOW_CAP");
    s.spent[coin] = { windowStart: live ? cur.windowStart : t, total: (used + spend).toString() };
    this.counted.get(c.requestId)?.spent.push({ coin, base: spend, at: t });
    return this.decide(prop, true, "ADMIT", p, s);
  }

  private decide(prop: Proposal, admit: boolean, reason: Reason, p: PolicyPublic, s?: State): Decision {
    if (s) this.save(p, s);
    return { admit, reason, policyVersion: p.policyVersion, entryHash: this.log(prop, admit, reason, p) };
  }
  private log(prop: Proposal, admit: boolean, reason: Reason, p: PolicyPublic): string {
    const f = this.path("decisions.log.jsonl");
    const text = existsSync(f) ? readFileSync(f, "utf8") : "";
    const { lines, whole } = logLines(text);
    if (whole.length < text.length) {
      process.stderr.write("rules: dropped a last line of the decision log that a crash cut short\n");
      truncateSync(f, Buffer.byteLength(whole));
    }
    const prev = lines.length ? JSON.parse(lines[lines.length - 1]).hash : "0".repeat(64);
    const body = {
      seq: lines.length,
      at: new Date(this.now()).toISOString(),
      tool: prop.tool,
      decision: admit ? "admit" : "refuse",
      reason,
      policyVersion: p.policyVersion,
      policyFingerprint: fingerprint(p),
      proposalCommit: sha(p.salt + canonical(prop)),
      prev,
    };
    const hash = sha(canonical(body));
    // A crash between an entry and its newline leaves a whole last entry with none: the next one starts a line.
    const lead = whole && !whole.endsWith("\n") ? "\n" : "";
    appendSynced(f, lead + JSON.stringify({ ...body, hash }) + "\n");
    return hash;
  }
}

function entryOf(line: string): Record<string, unknown> | undefined {
  try {
    const entry: unknown = JSON.parse(line);
    return entry !== null && typeof entry === "object" && !Array.isArray(entry)
      ? (entry as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** `tornTail` marks a last line a crash cut short; the entries before it are verified and counted. */
export function verifyLog(text: string): {
  ok: boolean;
  entries: number;
  brokenAt?: number;
  tornTail?: true;
} {
  const { lines, whole } = logLines(text);
  let prev = "0".repeat(64);
  for (let i = 0; i < lines.length; i++) {
    const entry = entryOf(lines[i]);
    if (!entry) return { ok: false, entries: lines.length, brokenAt: i };
    const { hash, ...body } = entry;
    if (body.prev !== prev || body.seq !== i || sha(canonical(body)) !== hash)
      return { ok: false, entries: lines.length, brokenAt: i };
    prev = hash;
  }
  return {
    ok: true,
    entries: lines.length,
    ...(whole.length < text.length ? { tornTail: true as const } : {}),
  };
}
