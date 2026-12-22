/// Depth-32 Poseidon Indexed Merkle Tree (IMT) for Sui Move.
///
/// Stores leaves (value, next_index, next_value) as a sorted linked list starting from the
/// zero sentinel leaf (next_value == 0 denotes the maximum element). Supports O(log N)
/// incremental root updates, an 8-root sliding ring buffer, and on-chain / ZK non-membership
/// gap verification. All tree state lives in dynamic fields attached to a caller-supplied &mut UID,
/// so existing shared objects can adopt an IMT in an upgrade without changing struct layouts.
module sui_spent_imt::spent_imt;

use sui::dynamic_field as df;
use sui::poseidon::poseidon_bn254;

/// BN254 Poseidon domain separator for IMT leaf hashes.
const DOM_IMT: u256 = 7310313288123379060;
const LEVELS: u8 = 32;
const ROOT_RING: u64 = 8;

const E_LOW: u64 = 47_016;
const E_FULL: u64 = 47_018;

public struct MetaKey has copy, drop, store {}

public struct NodeKey has copy, drop, store { level: u8, index: u64 }

public struct LeafKey has copy, drop, store { index: u64 }

public struct Leaf has copy, drop, store { value: u256, next_index: u64, next_value: u256 }

public struct Meta has copy, drop, store { zeros: vector<u256>, roots: vector<u256>, root_at: u64, size: u64 }

/// Inserts `x` after the leaf at `low`, whose gap must hold it, and returns the new root.
public fun insert(id: &mut UID, x: u256, low: u64): u256 {
    if (!df::exists(id, MetaKey {})) start(id);
    let mut meta: Meta = *df::borrow(id, MetaKey {});
    let n = meta.size;
    assert!(n < 1 << LEVELS, E_FULL);
    assert!(df::exists(id, LeafKey { index: low }), E_LOW);
    let old: Leaf = *df::borrow(id, LeafKey { index: low });
    assert!(old.value < x && (old.next_value == 0 || x < old.next_value), E_LOW);
    let lowered = Leaf { value: old.value, next_index: n, next_value: x };
    *df::borrow_mut(id, LeafKey { index: low }) = lowered;
    write_path(id, &meta.zeros, low, leaf_hash(&lowered));
    let added = Leaf { value: x, next_index: old.next_index, next_value: old.next_value };
    df::add(id, LeafKey { index: n }, added);
    let root = write_path(id, &meta.zeros, n, leaf_hash(&added));
    let at = (meta.root_at + 1) % ROOT_RING;
    *&mut meta.roots[at] = root;
    meta.root_at = at;
    meta.size = n + 1;
    *df::borrow_mut(id, MetaKey {}) = meta;
    root
}

public fun root(id: &UID): u256 {
    if (!df::exists(id, MetaKey {})) return empty_root();
    let meta: &Meta = df::borrow(id, MetaKey {});
    meta.roots[meta.root_at]
}

public fun is_known_root(id: &UID, root: u256): bool {
    if (!df::exists(id, MetaKey {})) return root == empty_root();
    let meta: &Meta = df::borrow(id, MetaKey {});
    root != 0 && meta.roots.contains(&root)
}

public fun size(id: &UID): u64 {
    if (!df::exists(id, MetaKey {})) return 1;
    let meta: &Meta = df::borrow(id, MetaKey {});
    meta.size
}

public fun leaf(id: &UID, index: u64): (u256, u64, u256) {
    let l: &Leaf = df::borrow(id, LeafKey { index });
    (l.value, l.next_index, l.next_value)
}

public fun levels(): u8 { LEVELS }

public fun root_ring(): u64 { ROOT_RING }

public fun dom_imt(): u256 { DOM_IMT }

/// Returns true iff x is strictly inside the gap of the leaf at low, proving non-membership.
public fun verify_non_membership_gap(id: &UID, x: u256, low: u64): bool {
    if (x == 0) return false;
    if (!df::exists(id, MetaKey {})) return low == 0;
    if (!df::exists(id, LeafKey { index: low })) return false;
    let l: &Leaf = df::borrow(id, LeafKey { index: low });
    l.value < x && (l.next_value == 0 || x < l.next_value)
}

fun start(id: &mut UID) {
    let zeros = zeros();
    let first = Leaf { value: 0, next_index: 0, next_value: 0 };
    df::add(id, LeafKey { index: 0 }, first);
    let root = write_path(id, &zeros, 0, leaf_hash(&first));
    let roots = vector::tabulate!(ROOT_RING, |i| if (i == 0) root else 0);
    df::add(id, MetaKey {}, Meta { zeros, roots, root_at: 0, size: 1 });
}

/// Writes `node` at leaf `index` and every parent up to the root, which it returns.
fun write_path(id: &mut UID, zeros: &vector<u256>, index: u64, leaf: u256): u256 {
    let (mut node, mut position) = (leaf, index);
    LEVELS.do!(|level| {
        set_node(id, level, position, node);
        let sibling = node_at(id, zeros, level, position ^ 1);
        node = if (position % 2 == 0) hash_pair(node, sibling) else hash_pair(sibling, node);
        position = position / 2;
    });
    node
}

fun set_node(id: &mut UID, level: u8, index: u64, value: u256) {
    let key = NodeKey { level, index };
    if (df::exists(id, key)) *df::borrow_mut(id, key) = value else df::add(id, key, value);
}

fun node_at(id: &UID, zeros: &vector<u256>, level: u8, index: u64): u256 {
    let key = NodeKey { level, index };
    if (df::exists(id, key)) *df::borrow(id, key) else zeros[level as u64]
}

fun zeros(): vector<u256> {
    let mut zeros = vector[0];
    (LEVELS - 1).do!(|i| {
        let z = zeros[i as u64];
        zeros.push_back(hash_pair(z, z));
    });
    zeros
}

fun empty_root(): u256 {
    let zeros = zeros();
    let mut node = leaf_hash(&Leaf { value: 0, next_index: 0, next_value: 0 });
    LEVELS.do!(|level| node = hash_pair(node, zeros[level as u64]));
    node
}

fun leaf_hash(l: &Leaf): u256 {
    poseidon_bn254(&vector[DOM_IMT, l.value, l.next_index as u256, l.next_value])
}

fun hash_pair(left: u256, right: u256): u256 { poseidon_bn254(&vector[left, right]) }

/// The leaf whose gap holds `x`, by a walk of the list: the caller's work off chain.
#[test_only]
public fun low_for_testing(id: &UID, x: u256): u64 {
    if (!df::exists(id, MetaKey {})) return 0;
    let mut at = 0;
    loop {
        let l: &Leaf = df::borrow(id, LeafKey { index: at });
        if (l.next_value == 0 || x < l.next_value) return at;
        at = l.next_index;
    }
}

#[test_only]
public fun node_for_testing(id: &UID, level: u8, index: u64): u256 {
    let meta: &Meta = df::borrow(id, MetaKey {});
    node_at(id, &meta.zeros, level, index)
}

#[test_only]
public fun code_low_for_testing(): u64 { E_LOW }
