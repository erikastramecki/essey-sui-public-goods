-- sui-lean:proof-source v1
import sui_zk_membership_specs.Mint
import Proofs.MembershipMint

-- sui-lean:obligation-fingerprint v1 name=from_proof_seal_canonical_correct sha256=11589005981d48c2d0c463e4dc3f75ef227b43f8d3022aa60c392b02ee4f9008
namespace sui_zk_membership_specs.Mint_Proofs
set_option maxRecDepth 4096 in
set_option maxHeartbeats 8000000 in
set_option synthInstance.maxHeartbeats 4000000 in
set_option linter.unusedVariables false in
theorem from_proof_seal_canonical_correct (key : _root_.sui_zk_membership.Membership.PassKey) (tag : BoundedNat (2^256)) (proof : (List (BoundedNat (2^8)))) (seal_ : _root_.sui_zk_membership.Membership.SealContext) (nonce : BoundedNat (2^256)) (clock : _root_.Clock.Clock) : sui_zk_membership_specs.Mint.from_proof_seal_canonical_correct key tag proof seal_ nonce clock :=
  by
  unfold sui_zk_membership_specs.Mint.from_proof_seal_canonical_correct
  intro hna
  have h : sui_zk_membership.Membership.from_proof_seal.aborts key tag proof seal_ nonce clock = .NoAbort := by
    revert hna
    unfold sui_zk_membership_specs.Mint.from_proof_seal_canonical.aborts
    cases sui_zk_membership.Membership.from_proof_seal.aborts key tag proof seal_ nonce clock <;> simp
  obtain ⟨c1, c2, _⟩ := Proofs.MembershipMint.from_proof_seal_checks key tag proof seal_ nonce clock h
  have e1 : BoundedNat.lt tag sui_zk_membership_specs.Mint.large_uint_u256_21888242871839275222246405745257275088548364400416034343698204186575808495617 = true := by
    rw [Proofs.MembershipBase.lt_dec,
      sui_zk_membership_specs.Mint.large_uint_u256_21888242871839275222246405745257275088548364400416034343698204186575808495617_val]
    exact decide_eq_true c1
  have e2 : BoundedNat.lt nonce sui_zk_membership_specs.Mint.large_uint_u256_21888242871839275222246405745257275088548364400416034343698204186575808495617 = true := by
    rw [Proofs.MembershipBase.lt_dec,
      sui_zk_membership_specs.Mint.large_uint_u256_21888242871839275222246405745257275088548364400416034343698204186575808495617_val]
    exact decide_eq_true c2
  unfold sui_zk_membership_specs.Mint.from_proof_seal_canonical.ensures
  simp [e1, e2]

end sui_zk_membership_specs.Mint_Proofs
export sui_zk_membership_specs.Mint_Proofs (from_proof_seal_canonical_correct)

