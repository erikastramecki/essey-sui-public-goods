import assert from "node:assert/strict";
import { test } from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  canonical,
  intentSha256,
  keyId,
  signAttestation,
  verifyAttestation,
  type ReceiptTarget,
} from "../src/index.js";

test("canonical JSON sorts keys recursively regardless of insertion order", () => {
  const a = { b: 1, a: { z: true, m: [3, { y: "ok", x: 0 }] } };
  const b = { a: { m: [3, { x: 0, y: "ok" }], z: true }, b: 1 };
  assert.equal(canonical(a), canonical(b));
  assert.equal(intentSha256(a), intentSha256(b));
});

test("signAttestation and verifyAttestation pass on honest data and reject tampering", () => {
  const secret = new Uint8Array(32).fill(7);
  const pub = ed25519.getPublicKey(secret);
  const expectedKey = keyId(pub);

  const target: ReceiptTarget = {
    intent: { action: "transfer", coin: "sui", amount: "1.5", to: "0xabc" },
    proofSha256: "a".repeat(64),
    txDigest: "BMGz7bWe4s7RqwtbEgNvaJ7hdhWTdEAPPdCEdEvR9cku",
    checkpointTimestampMs: 1_760_000_005_000,
  };
  const att = signAttestation(secret, target.intent, target.proofSha256, target.txDigest);
  const record = {
    intent: target.intent,
    proofSha256: target.proofSha256,
    agentKeyId: expectedKey,
    createdAtMs: 1_760_000_001_000,
  };

  const ok = verifyAttestation(target, att, expectedKey, record);
  assert.equal(ok.filter((c) => !c.ok).length, 0);

  // Wrong expected agent key id fails attribution check.
  const wrongKey = verifyAttestation(target, att, "0".repeat(32), record);
  assert.ok(wrongKey.some((c) => !c.ok && c.detail === "another key"));

  // Tampered intent fails intent check.
  const badIntent = verifyAttestation(
    { ...target, intent: { ...target.intent as object, amount: "9.9" } },
    att,
    expectedKey,
  );
  assert.ok(badIntent.some((c) => !c.ok && c.detail === "intent hash differs"));

  // Record timestamp after checkpoint fails.
  const lateRecord = verifyAttestation(target, att, expectedKey, {
    ...record,
    createdAtMs: 1_760_000_009_000,
  });
  assert.ok(lateRecord.some((c) => !c.ok && c.detail === "record is later than the checkpoint"));
});
