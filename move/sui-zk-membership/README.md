# sui-zk-membership

Zero-knowledge credentialed membership for Sui Move, backed by a BN254 Groth16 + EdDSA-Poseidon Circom circuit and **20 machine-checked Lean 4 theorems**.

## What It Solves

Applications on Sui (DeFi rooms, RWA venues, private DAOs, Seal-encrypted data rooms) frequently need to verify that a caller holds a valid, unexpired, role-scoped credential issued by an authority **without revealing which credential, who the user is, or when the credential expires**.

`sui-zk-membership` provides:
- **Zero external Move dependencies** — compiles with only `std` and `sui`.
- **Hidden credential expiry** — `horizons(clock)` derives two sliding time horizons from the Sui `Clock` and runs Groth16 verification on both, so neither calldata nor gas leaks the credential's expiry bucket.
- **Role-locked issuer keys & epoch revocation** — issuer keys are permanently bound to their initial role (`MEMBER` or `KEEPER`, canonicalized under BabyJubJub negation), and `bump_epoch` revokes all prior credentials in one transaction.
- **Generic domain-separated Seal contexts** — callers supply their own `domain_tag` bytes to `seal_context` / `seal_bind` for custom Seal decryption policies.
- **Formal verification** — includes `formal/membership_specs/` with 20 Lean 4 proofs covering credential consumption lanes, horizon bounds, issuer key rotation/migration, and canonical field checks.

## Layout
- `sources/membership.move` — Sui Move verifier, `PassKey`, `PassAdminCap`, `Membership` hot-potato receipt, and `SealContext` builders.
- `tests/membership_tests.move` — Unit tests with real Groth16 proofs, role checks, epoch revocation, and version-gating tests.
- `circuits/membership_v4.circom` — Circom 2.2.2 circuit (depends only on `circomlib`).
- `formal/membership_specs/` — Move spec harness and 20 Lean 4 proofs (for `sui-prover`).

## Running Tests

```bash
sui move test
```

> **Note on Verifying Key:** The embedded VK constant in `sources/membership.move` is a test-only key (`SETUP_TEST_ONLY = true`) for running the included unit tests. Replace it with your own multi-party ceremony verifying key before any mainnet deployment.

## License

Dual-licensed under [MIT](../../LICENSE-MIT) or [Apache-2.0](../../LICENSE-APACHE).
