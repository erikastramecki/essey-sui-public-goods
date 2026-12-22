// Checkpoint evidence: decode CheckpointSummary BCS, check the committee's aggregate BLS signature,
// and walk the committee forward through end-of-epoch checkpoints (the sui-light-client trust chain).
import { bcs } from "@mysten/bcs";
import { blsVerifyAggregate, hex, suiDigest } from "./crypto.js";

const Digest = bcs.byteVector(); // Sui Digest serializes as 32 length-prefixed bytes
const GasCostSummary = bcs.struct("GasCostSummary", {
  computation_cost: bcs.u64(),
  storage_cost: bcs.u64(),
  storage_rebate: bcs.u64(),
  non_refundable_storage_fee: bcs.u64(),
});
const CheckpointCommitment = bcs.enum("CheckpointCommitment", {
  ECMHLiveObjectSetDigest: Digest,
  CheckpointArtifactsDigest: Digest,
});
const EndOfEpochData = bcs.struct("EndOfEpochData", {
  next_epoch_committee: bcs.vector(bcs.tuple([bcs.byteVector(), bcs.u64()])),
  next_epoch_protocol_version: bcs.u64(),
  epoch_commitments: bcs.vector(CheckpointCommitment),
});
export const CheckpointSummary = bcs.struct("CheckpointSummary", {
  epoch: bcs.u64(),
  sequence_number: bcs.u64(),
  network_total_transactions: bcs.u64(),
  content_digest: Digest,
  previous_digest: bcs.option(Digest),
  epoch_rolling_gas_cost_summary: GasCostSummary,
  timestamp_ms: bcs.u64(),
  checkpoint_commitments: bcs.vector(CheckpointCommitment),
  end_of_epoch_data: bcs.option(EndOfEpochData),
  version_specific_data: bcs.byteVector(),
});

export type Committee = { epoch: number; members: { pk: Uint8Array; stake: bigint }[] };

export function committeeFromEndOfEpoch(summaryBcs: Uint8Array): Committee {
  const s = CheckpointSummary.parse(summaryBcs);
  if (!s.end_of_epoch_data) throw new Error("not an end-of-epoch checkpoint");
  const members = s.end_of_epoch_data.next_epoch_committee.map(([pk, stake]: any) => ({
    pk: Uint8Array.from(pk),
    stake: BigInt(stake),
  }));
  // Sui's Committee orders members by AuthorityName (public key bytes); signer bitmaps index into this order.
  members.sort((a: any, b: any) => Buffer.compare(Buffer.from(a.pk), Buffer.from(b.pk)));
  return { epoch: Number(s.epoch) + 1, members };
}

export function committeeHash(c: Committee): string {
  const parts = c.members.map((m) =>
    Buffer.concat([Buffer.from(m.pk), Buffer.from(m.stake.toString(16).padStart(16, "0"), "hex")]),
  );
  return suiDigest("SuiLightCommittee", Buffer.concat([Buffer.from(c.epoch.toString()), ...parts]));
}

/** Verify a certified checkpoint summary against a committee. Returns the decoded summary. */
export function verifyCertifiedSummary(
  summaryBcs: Uint8Array,
  sigB64: string,
  signers: number[],
  committee: Committee,
) {
  const s = CheckpointSummary.parse(summaryBcs);
  const epoch = Number(s.epoch);
  if (epoch !== committee.epoch)
    throw new Error(`summary epoch ${epoch} != committee epoch ${committee.epoch}`);
  const total = committee.members.reduce((a, m) => a + m.stake, 0n);
  let signed = 0n;
  const pks: Uint8Array[] = [];
  // Sui's signers map is a set (a RoaringBitmap in AuthorityQuorumSignInfo): each member's stake counts once.
  let last = -1;
  for (const i of signers) {
    const m = committee.members[i];
    if (!m) throw new Error(`signer index ${i} outside committee`);
    if (i <= last) throw new Error(`signer index ${i} repeated or out of order`);
    last = i;
    signed += m.stake;
    pks.push(m.pk);
  }
  // Sui quorum: 2f+1 of total voting power (total is 10,000, threshold 6,667).
  const quorum = (total * 2n) / 3n + 1n;
  if (signed < quorum) throw new Error(`signers hold ${signed} of ${total}, below quorum ${quorum}`);
  // Signed message: bcs(IntentMessage{ intent: [scope=2 CheckpointSummary, version 0, app 0], value }) || epoch u64 LE.
  const epochLe = Buffer.alloc(8);
  epochLe.writeBigUInt64LE(BigInt(epoch));
  const msg = Buffer.concat([Buffer.from([2, 0, 0]), Buffer.from(summaryBcs), epochLe]);
  const ok = blsVerifyAggregate(Buffer.from(sigB64, "base64"), msg, pks);
  if (!ok) throw new Error("aggregate BLS signature does not verify");
  return {
    summary: s,
    signedStake: signed.toString(),
    totalStake: total.toString(),
    digest: suiDigest("CheckpointSummary", summaryBcs),
  };
}

const ExecutionDigests = bcs.struct("ExecutionDigests", { transaction: Digest, effects: Digest });
const UserSignature = bcs.byteVector(); // GenericSignature serializes as length-prefixed bytes
// V2 pairs each signature with the AddressAliases version it was checked under. Testnet serves V2 at epoch 1308.
const CheckpointContents = bcs.enum("CheckpointContents", {
  V1: bcs.struct("CheckpointContentsV1", {
    transactions: bcs.vector(ExecutionDigests),
    user_signatures: bcs.vector(bcs.vector(UserSignature)),
  }),
  V2: bcs.struct("CheckpointContentsV2", {
    transactions: bcs.vector(
      bcs.struct("CheckpointTransactionContents", {
        digest: ExecutionDigests,
        user_signatures: bcs.vector(bcs.tuple([UserSignature, bcs.option(bcs.u64())])),
      }),
    ),
  }),
});

/**
 * Review round 2 M2: the (tx digest, effects digest) pair must be one entry of the contents' transactions list. The
 * contents also hold user signatures, whose bytes a sender chooses, so nothing outside that list is read. Contents
 * that do not decode as V1 or V2, or do not re-encode to the same bytes, throw.
 */
export function contentsInclude(
  contentBcs: Uint8Array,
  txDigest: Uint8Array,
  effectsDigest: Uint8Array,
): boolean {
  const parsed = CheckpointContents.parse(contentBcs);
  if (!Buffer.from(CheckpointContents.serialize(parsed).toBytes()).equals(Buffer.from(contentBcs)))
    throw new Error("checkpoint contents are not canonical BCS");
  const listed: { transaction: Iterable<number>; effects: Iterable<number> }[] = parsed.V1
    ? parsed.V1.transactions
    : parsed.V2!.transactions.map((t) => t.digest);
  const same = (a: Iterable<number>, b: Uint8Array) => Buffer.from(Uint8Array.from(a)).equals(Buffer.from(b));
  return listed.some((d) => same(d.transaction, txDigest) && same(d.effects, effectsDigest));
}
export type EpochTransition = {
  summaryBcs: Uint8Array;
  sigB64: string;
  signers: number[];
};

/**
 * Walk a Sui validator committee forward from a trusted anchor committee through a sequence of
 * certified end-of-epoch checkpoints, verifying each BLS12-381 quorum certificate along the way.
 */
export function walkCommitteeEpochs(anchor: Committee, transitions: EpochTransition[]): Committee {
  let current = anchor;
  for (const step of transitions) {
    verifyCertifiedSummary(step.summaryBcs, step.sigB64, step.signers, current);
    current = committeeFromEndOfEpoch(step.summaryBcs);
  }
  return current;
}

export { CheckpointContents, ExecutionDigests, hex };
