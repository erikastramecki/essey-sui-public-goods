# sui-spent-imt

A standalone, zero-dependency Move library implementing a **depth-32 BN254 Poseidon Indexed Merkle Tree (IMT)** on Sui.

## Why an Indexed Merkle Tree?

Standard append-only Merkle trees prove *membership* efficiently, but proving *non-membership* (e.g., that a nullifier has not been spent, a credential has not been revoked, or a Seal policy leaf is still live) requires proving a gap between two adjacent sorted values. An Indexed Merkle Tree maintains every inserted value in a sorted linked list of leaves `(value, next_index, next_value)` anchored at the zero sentinel leaf, so both:
- **On-chain insertion** is O(log N) with a caller-supplied `low` leaf index hint (no on-chain sorting or linear scan), and
- **ZK / on-chain non-membership** is a single Merkle proof showing `low.value < x < low.next_value` (or `low.next_value == 0` when `x` exceeds the maximum).

## Features
- **Zero external Move dependencies** — uses only Sui's native `sui::poseidon::poseidon_bn254` and `sui::dynamic_field`.
- **Upgrade-safe storage** — attaches all nodes, leaves, and metadata as dynamic fields on any caller-owned `&mut UID`, requiring no struct layout changes.
- **8-root sliding ring buffer** — `is_known_root(&id, root)` accepts recent roots so concurrent ZK provers do not race against new insertions.
- **Non-membership gap helper** — `verify_non_membership_gap(&id, x, low)` verifies that `x` lies strictly inside `low`'s gap.

## Usage

```move
use sui_spent_imt::spent_imt;

// Insert a nullifier x using off-chain computed low leaf index:
let new_root: u256 = spent_imt::insert(&mut state.id, x, low_index);

// Check whether a proof's root is still in the 8-root ring:
assert!(spent_imt::is_known_root(&state.id, claimed_root), E_STALE_ROOT);

// Verify non-membership of y given low leaf index:
assert!(spent_imt::verify_non_membership_gap(&state.id, y, low_index), E_ALREADY_SPENT);
```

## Running Tests

```bash
sui move test
```

## License

Dual-licensed under [MIT](../../LICENSE-MIT) or [Apache-2.0](../../LICENSE-APACHE).
