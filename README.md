# Essey Sui Public Goods

Standalone, zero-lock-in **Sui Move** and **TypeScript** libraries extracted from Essey's protocol infrastructure and released as free public goods for the Sui builder ecosystem.

Every package in this monorepo is independently usable, has zero Essey core dependencies, and is dual-licensed under **MIT** and **Apache-2.0**.

## Packages

| Package | Stack | What It Gives Sui Builders |
|---|---|---|
| [`packages/sui-light-receipts`](./packages/sui-light-receipts) | TypeScript | Offline Sui BLS12-381 checkpoint & epoch committee light-client verification (V1 & V2 `CheckpointContents`) + Ed25519 agent intent attestation — zero RPC trust required. |
| [`move/sui-zk-membership`](./move/sui-zk-membership) | Sui Move + Circom + Lean 4 | Anonymous credentialed membership (BN254 Groth16 + EdDSA-Poseidon) with hidden expiry horizons, role-locked issuer keys, epoch revocation, caller-supplied Seal domain tags, and **20 machine-checked Lean 4 proofs**. |
| [`move/sui-spent-imt`](./move/sui-spent-imt) | Sui Move | Standalone depth-32 BN254 Poseidon Indexed Merkle Tree (IMT) with O(log N) dynamic-field updates, an 8-root sliding ring buffer, and ZK/on-chain non-membership gap verification. |
| [`packages/mcp-rules-proxy`](./packages/mcp-rules-proxy) | TypeScript | Manifest-driven MCP stdio policy proxy with XChaCha20-Poly1305 sealed spend/borrow caps, counterparty allowlists, two-phase confirm hooks, and SHA-256 hash-chained audit logs. |

## Quickstart

### TypeScript Packages
```bash
# Offline Sui light-client receipts & Ed25519 attestations
cd packages/sui-light-receipts
npm ci && npm run typecheck && npm run build && npm test

# Manifest-driven MCP agent policy proxy
cd ../../packages/mcp-rules-proxy
npm ci && npm run typecheck && npm run build && npm test
```

### Sui Move Packages
```bash
# Standalone Poseidon Indexed Merkle Tree
cd move/sui-spent-imt
sui move test

# Anonymous ZK Credentialed Membership
cd ../sui-zk-membership
sui move test
```

## Formal Verification

The `sui-zk-membership` package includes its 20 Lean 4 proofs under [`move/sui-zk-membership/formal/membership_specs/`](./move/sui-zk-membership/formal/membership_specs). For the broader Sui Prover Lean 4 proof suite, circuit soundness checks, and verification tooling, see [Essey-Markets-V4-Verify-](https://github.com/erikastramecki/Essey-Markets-V4-Verify-).

## License

Dual-licensed under either of:

- [MIT License](./LICENSE-MIT)
- [Apache License, Version 2.0](./LICENSE-APACHE)

at your option.
