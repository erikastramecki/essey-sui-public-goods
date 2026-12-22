-- sui-lean:proof-source v1
import sui_zk_membership_specs.Consume
import Proofs.MembershipPass

-- sui-lean:obligation-fingerprint v1 name=consume_for_seal_refuses_unsealed_correct sha256=043f4da20f5d47d861d7550a33ed47fdbe3553f57b9026dc8e33215894c632fc
namespace sui_zk_membership_specs.Consume_Proofs
set_option maxRecDepth 4096 in
set_option maxHeartbeats 8000000 in
set_option synthInstance.maxHeartbeats 4000000 in
set_option linter.unusedVariables false in
theorem consume_for_seal_refuses_unsealed_correct (tag : BoundedNat (2^256)) (room : _root_.Object.ID) (domain : BoundedNat (2^8)) (role : BoundedNat (2^8)) (n0 : (_root_.MoveOption.MoveOption (BoundedNat (2^256)))) (nonce : BoundedNat (2^256)) (expected : _root_.sui_zk_membership.Membership.SealContext) : sui_zk_membership_specs.Consume.consume_for_seal_refuses_unsealed_correct tag room domain role n0 nonce expected :=
  by
  unfold sui_zk_membership_specs.Consume.consume_for_seal_refuses_unsealed_correct
  intro hna
  have h : sui_zk_membership.Membership.consume_for_seal.aborts
      (sui_zk_membership.Membership.mint_for_testing tag room domain role n0 nonce) expected = .NoAbort := by
    revert hna
    unfold sui_zk_membership_specs.Consume.consume_for_seal_refuses_unsealed.aborts
    simp only [sui_zk_membership.Membership.mint_for_testing.aborts, sui_zk_membership.Membership.mint_seal_for_testing.aborts,
      _root_.MoveOption.none.aborts, _root_.MoveOption.some.aborts, _root_.MoveOption.is_none.aborts]
    cases sui_zk_membership.Membership.consume_for_seal.aborts
      (sui_zk_membership.Membership.mint_for_testing tag room domain role n0 nonce) expected <;> simp
  have hc := (Proofs.MembershipPass.consume_for_seal_returns_iff _ _).mp h
  exfalso
  simp [Proofs.MembershipPass.SealClass, Proofs.MembershipPass.NoN0, sui_zk_membership.Membership.mint_for_testing, sui_zk_membership.Membership.mint_seal_for_testing,
    Proofs.MembershipBase.eq_dec, Proofs.MembershipBase.neq_dec, Proofs.MembershipBase.v8_0, Proofs.MembershipBase.v8_1, Proofs.MembershipBase.v8_3,
    Proofs.MembershipBase.v8_4, Proofs.MembershipBase.v256_0, _root_.MoveOption.is_none, _root_.MoveOption.none, _root_.MoveOption.some,
    _root_.MoveVector.empty, _root_.MoveVector.singleton, _root_.MoveVector.is_empty, Proofs.MembershipPass.opt_eq_some, Proofs.MembershipPass.opt_eq_mk] at hc

end sui_zk_membership_specs.Consume_Proofs
export sui_zk_membership_specs.Consume_Proofs (consume_for_seal_refuses_unsealed_correct)

