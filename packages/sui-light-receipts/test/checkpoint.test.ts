import assert from "node:assert/strict";
import { test } from "node:test";
import { bls12_381 } from "@noble/curves/bls12-381.js";
import {
  CheckpointContents,
  CheckpointSummary,
  committeeFromEndOfEpoch,
  committeeHash,
  contentsInclude,
  verifyCertifiedSummary,
  walkCommitteeEpochs,
  type Committee,
} from "../src/index.js";

function makeValidator(seedByte: number, stake: bigint) {
  const sk = new Uint8Array(32).fill(seedByte);
  const pk = bls12_381.shortSignatures.getPublicKey(sk).toBytes();
  return { sk, pk, stake };
}

function makeCommittee(epoch: number, validators: { sk: Uint8Array; pk: Uint8Array; stake: bigint }[]) {
  const sorted = [...validators].sort((a, b) => Buffer.compare(Buffer.from(a.pk), Buffer.from(b.pk)));
  const committee: Committee = {
    epoch,
    members: sorted.map((v) => ({ pk: v.pk, stake: v.stake })),
  };
  return { committee, sorted };
}

function signSummary(
  summaryBcs: Uint8Array,
  epoch: number,
  sortedValidators: { sk: Uint8Array }[],
  signerIndices: number[],
): string {
  const epochLe = Buffer.alloc(8);
  epochLe.writeBigUInt64LE(BigInt(epoch));
  const msg = Buffer.concat([Buffer.from([2, 0, 0]), Buffer.from(summaryBcs), epochLe]);
  const ss = bls12_381.shortSignatures;
  const h = ss.hash(msg);
  const sigs = signerIndices.map((i) => ss.sign(h, sortedValidators[i].sk));
  const agg = ss.aggregateSignatures(sigs);
  return Buffer.from(agg.toBytes()).toString("base64");
}

function makeSummaryBcs(epoch: number, seq: number, nextCommittee?: Committee): Uint8Array {
  const zeroDigest = new Uint8Array(32).fill(seq & 0xff);
  return CheckpointSummary.serialize({
    epoch: BigInt(epoch),
    sequence_number: BigInt(seq),
    network_total_transactions: BigInt(seq * 10),
    content_digest: zeroDigest,
    previous_digest: null,
    epoch_rolling_gas_cost_summary: {
      computation_cost: 0n,
      storage_cost: 0n,
      storage_rebate: 0n,
      non_refundable_storage_fee: 0n,
    },
    timestamp_ms: BigInt(1_760_000_000_000 + seq * 1000),
    checkpoint_commitments: [],
    end_of_epoch_data: nextCommittee
      ? {
          next_epoch_committee: nextCommittee.members.map((m) => [m.pk, m.stake] as const),
          next_epoch_protocol_version: 70n,
          epoch_commitments: [],
        }
      : null,
    version_specific_data: new Uint8Array([]),
  }).toBytes();
}

test("verifies a valid BLS12-381 quorum certificate and rejects repeated, out-of-order, or under-quorum signers", () => {
  const { committee, sorted } = makeCommittee(42, [
    makeValidator(1, 3333n),
    makeValidator(2, 3333n),
    makeValidator(3, 3333n),
    makeValidator(4, 1n),
  ]);
  const summaryBcs = makeSummaryBcs(42, 100);

  // Full committee (10,000 / 10,000) verifies.
  const fullSig = signSummary(summaryBcs, 42, sorted, [0, 1, 2, 3]);
  const res = verifyCertifiedSummary(summaryBcs, fullSig, [0, 1, 2, 3], committee);
  assert.equal(res.signedStake, "10000");
  assert.equal(res.totalStake, "10000");
  assert.ok(res.digest.length > 30);

  // Out-of-order and duplicate signers are refused even with a valid aggregate signature.
  for (const badSigners of [
    [1, 0, 2, 3],
    [0, 1, 2, 3, 3],
    [0, 0, 1, 2, 3],
  ]) {
    assert.throws(
      () => verifyCertifiedSummary(summaryBcs, fullSig, badSigners, committee),
      /repeated or out of order/,
    );
  }

  // Below 2f+1 quorum (6,666 < 6,667) is refused.
  const lowIndices = sorted
    .map((v, i) => ({ v, i }))
    .filter((x) => x.v.stake === 3333n)
    .slice(0, 2)
    .map((x) => x.i);
  const lowSig = signSummary(summaryBcs, 42, sorted, lowIndices);
  assert.throws(
    () => verifyCertifiedSummary(summaryBcs, lowSig, lowIndices, committee),
    /below quorum 6667/,
  );

  // Epoch mismatch is refused.
  const wrongEpochBcs = makeSummaryBcs(43, 101);
  assert.throws(
    () => verifyCertifiedSummary(wrongEpochBcs, fullSig, [0, 1, 2, 3], committee),
    /summary epoch 43 != committee epoch 42/,
  );
});

test("walks validator committees across multiple epochs via certified end-of-epoch checkpoints", () => {
  const e10 = makeCommittee(10, [makeValidator(11, 4000n), makeValidator(12, 3000n), makeValidator(13, 3000n)]);
  const e11 = makeCommittee(11, [makeValidator(21, 5000n), makeValidator(22, 3000n), makeValidator(23, 2000n)]);
  const e12 = makeCommittee(12, [makeValidator(31, 6000n), makeValidator(32, 4000n)]);

  const eoe10 = makeSummaryBcs(10, 500, e11.committee);
  const sig10 = signSummary(eoe10, 10, e10.sorted, [0, 1, 2]);
  const eoe11 = makeSummaryBcs(11, 900, e12.committee);
  const sig11 = signSummary(eoe11, 11, e11.sorted, [0, 1, 2]);

  const derived11 = committeeFromEndOfEpoch(eoe10);
  assert.equal(committeeHash(derived11), committeeHash(e11.committee));

  const walked = walkCommitteeEpochs(e10.committee, [
    { summaryBcs: eoe10, sigB64: sig10, signers: [0, 1, 2] },
    { summaryBcs: eoe11, sigB64: sig11, signers: [0, 1, 2] },
  ]);
  assert.equal(walked.epoch, 12);
  assert.equal(committeeHash(walked), committeeHash(e12.committee));
});

test("contentsInclude verifies V1 and V2 CheckpointContents and rejects non-canonical bytes", () => {
  const tx = new Uint8Array(32).fill(0xaa);
  const fx = new Uint8Array(32).fill(0xbb);
  const other = new Uint8Array(32).fill(0xcc);

  const v1 = CheckpointContents.serialize({
    V1: {
      transactions: [{ transaction: tx, effects: fx }],
      user_signatures: [[new Uint8Array([1, 2, 3])]],
    },
  }).toBytes();
  assert.equal(contentsInclude(v1, tx, fx), true);
  assert.equal(contentsInclude(v1, tx, other), false);

  const v2 = CheckpointContents.serialize({
    V2: {
      transactions: [
        {
          digest: { transaction: tx, effects: fx },
          user_signatures: [[new Uint8Array([4, 5, 6]), 1n]],
        },
      ],
    },
  }).toBytes();
  assert.equal(contentsInclude(v2, tx, fx), true);
  assert.equal(contentsInclude(v2, other, fx), false);

  // Trailing garbage bytes are rejected as non-canonical BCS.
  const trailing = Buffer.concat([Buffer.from(v2), Buffer.from([0x00])]);
  assert.throws(() => contentsInclude(trailing, tx, fx), /not canonical BCS/);
});
