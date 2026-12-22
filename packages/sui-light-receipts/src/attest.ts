// Off-chain Ed25519 intent attestation for a Sui transaction receipt.
// A verifier names the expected agent keyId; anyone can sign a public tx digest, so an attestation
// establishes that the holder of the named Ed25519 key committed to the canonical intent and proof hash.
// Message = sha256("sui.light.receipt.attest.v1\n" || intentSha256 || "\n" || proofSha256 || "\n" || txDigest)
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hex, sha256hex } from "./crypto.js";

export type Check = { name: string; ok: boolean; detail?: string };

export type ReceiptTarget = {
  intent: unknown;
  proofSha256: string;
  txDigest: string;
  checkpointTimestampMs?: number | string;
};

export type IntentRecord = {
  intent: unknown;
  proofSha256: string;
  agentKeyId: string;
  createdAtMs: number;
};

/** Stable canonical JSON: object keys sorted lexicographically at every level, no whitespace. */
export function canonical(x: unknown): string {
  if (Array.isArray(x)) return "[" + x.map(canonical).join(",") + "]";
  if (x && typeof x === "object") {
    const obj = x as Record<string, unknown>;
    return (
      "{" +
      Object.keys(obj)
        .sort()
        .map((k) => JSON.stringify(k) + ":" + canonical(obj[k]))
        .join(",") +
      "}"
    );
  }
  return JSON.stringify(x);
}

export const intentSha256 = (intent: unknown): string =>
  sha256hex(new TextEncoder().encode(canonical(intent)));

export const attestMessage = (intentHash: string, proofSha: string, txDigest: string): Uint8Array =>
  sha256(new TextEncoder().encode(`sui.light.receipt.attest.v1\n${intentHash}\n${proofSha}\n${txDigest}`));

export const keyId = (pub: Uint8Array): string => sha256hex(pub).slice(0, 32);

export type Attestation = {
  v: 1;
  scheme: "ed25519";
  publicKey: string;
  keyId: string;
  intentSha256: string;
  proofSha256: string;
  txDigest: string;
  signature: string;
};

export function signAttestation(
  secret: Uint8Array,
  intent: unknown,
  proofSha: string,
  txDigest: string,
): Attestation {
  const pub = ed25519.getPublicKey(secret);
  const ih = intentSha256(intent);
  return {
    v: 1,
    scheme: "ed25519",
    publicKey: hex(pub),
    keyId: keyId(pub),
    intentSha256: ih,
    proofSha256: proofSha,
    txDigest,
    signature: hex(ed25519.sign(attestMessage(ih, proofSha, txDigest), secret)),
  };
}

export function verifyAttestation(
  target: ReceiptTarget,
  a: Attestation,
  expectKeyId: string,
  record?: IntentRecord,
): Check[] {
  const out: Check[] = [];
  const add = (name: string, f: () => boolean | string) => {
    try {
      const v = f();
      out.push({ name, ok: v === true, detail: v === true ? undefined : String(v) });
    } catch (e: unknown) {
      out.push({ name, ok: false, detail: e instanceof Error ? e.message : String(e) });
    }
  };
  add(
    "attestation names this receipt's intent",
    () => a.intentSha256 === intentSha256(target.intent) || "intent hash differs",
  );
  add(
    "attestation names this proof and tx",
    () => (a.proofSha256 === target.proofSha256 && a.txDigest === target.txDigest) || "proof or tx differs",
  );
  add("attestation key id = sha256(public key)", () => a.keyId === keyId(Buffer.from(a.publicKey, "hex")));
  add("attestation key is the agent key the verifier named", () =>
    /^[0-9a-f]{32}$/.test(String(expectKeyId))
      ? a.keyId === expectKeyId || "another key"
      : "no agent key id named",
  );
  add("attestation signature verifies (Ed25519)", () =>
    ed25519.verify(
      Buffer.from(a.signature, "hex"),
      attestMessage(a.intentSha256, a.proofSha256, a.txDigest),
      Buffer.from(a.publicKey, "hex"),
    ),
  );
  if (record) {
    add(
      "intent record equals the landed intent",
      () => canonical(record.intent) === canonical(target.intent) || "record differs from receipt",
    );
    add(
      "intent record names the same proof",
      () => record.proofSha256 === target.proofSha256 || "proof differs",
    );
    if (target.checkpointTimestampMs !== undefined) {
      add(
        "intent record timestamp is not after the checkpoint",
        () =>
          Number(record.createdAtMs) <= Number(target.checkpointTimestampMs) ||
          "record is later than the checkpoint",
      );
    }
    add("intent record key id = attestation key id", () => record.agentKeyId === a.keyId || "key differs");
  }
  return out;
}
