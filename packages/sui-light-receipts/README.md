# sui-light-receipts

Standalone, zero-RPC offline **Sui BLS12-381 checkpoint light-client verification** and **Ed25519 agent intent attestation** in TypeScript.

## What It Provides
- **Offline Sui Checkpoint Verification** (`checkpoint.ts`): Decodes canonical BCS `CheckpointSummary` and `CheckpointContents` (V1 and V2), verifies validator aggregate BLS12-381 signatures against 2f+1 stake quorum (rejecting duplicate or out-of-order signer indices), and checks transaction + effects digest inclusion.
- **Epoch Committee Walking** (`walkCommitteeEpochs`, `committeeFromEndOfEpoch`): Chains trust forward from a pinned anchor committee across end-of-epoch checkpoints with zero RPC trust.
- **Ed25519 Agent Intent Attestation** (`attest.ts`): Canonical JSON hashing, Ed25519 signing, and verifier-pinned `keyId` attribution tying an agent's pre-send intent record to a finalized Sui transaction digest.

## Quickstart

```ts
import {
  verifyCertifiedSummary,
  contentsInclude,
  walkCommitteeEpochs,
  signAttestation,
  verifyAttestation,
} from "sui-light-receipts";

// 1. Walk validator committee from a pinned epoch anchor
const activeCommittee = walkCommitteeEpochs(anchorCommittee, endOfEpochSteps);

// 2. Verify a checkpoint summary's BLS12-381 quorum signature
const certified = verifyCertifiedSummary(summaryBcs, sigB64, signerIndices, activeCommittee);

// 3. Verify that (txDigest, effectsDigest) is in canonical CheckpointContents (V1 or V2)
const included = contentsInclude(contentsBcs, txDigestBytes, effectsDigestBytes);

// 4. Sign & verify an agent's Ed25519 intent attestation
const attestation = signAttestation(agentSecretKey, intentObj, proofSha256, txDigestBase58);
const checks = verifyAttestation({ intent: intentObj, proofSha256, txDigest: txDigestBase58 }, attestation, expectedAgentKeyId);
```

## Build & Test

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

Dual-licensed under [MIT](../../LICENSE-MIT) or [Apache-2.0](../../LICENSE-APACHE).
