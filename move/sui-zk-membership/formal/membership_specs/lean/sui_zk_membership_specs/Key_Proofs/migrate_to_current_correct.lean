-- sui-lean:proof-source v1
import sui_zk_membership_specs.Key
import Proofs.MembershipKey

-- sui-lean:obligation-fingerprint v1 name=migrate_to_current_correct sha256=31c628106cd62be299c625c672b42ecc1be39df1df61e45a5ed68e6db6300636
namespace sui_zk_membership_specs.Key_Proofs
set_option maxRecDepth 4096 in
set_option maxHeartbeats 8000000 in
set_option synthInstance.maxHeartbeats 4000000 in
set_option linter.unusedVariables false in
theorem migrate_to_current_correct (cap : _root_.sui_zk_membership.Membership.PassAdminCap) (key : (Mutation _root_.sui_zk_membership.Membership.PassKey)) : sui_zk_membership_specs.Key.migrate_to_current_correct cap key :=
  by
  unfold sui_zk_membership_specs.Key.migrate_to_current_correct
  intro hna
  have h : sui_zk_membership.Membership.migrate.aborts cap key = .NoAbort := by
    revert hna
    unfold sui_zk_membership_specs.Key.migrate_to_current.aborts
    simp only [sui_zk_membership.Membership.code_version.aborts]
    cases sui_zk_membership.Membership.migrate.aborts cap key <;> simp
  have hlt := (Proofs.MembershipKey.migrate_returns_iff cap key).mp h
  unfold sui_zk_membership_specs.Key.migrate_to_current.ensures
  simp [sui_zk_membership.Membership.code_version, Proofs.MembershipKey.migrate_val cap key h,
    Proofs.MembershipBase.lt_dec, Proofs.MembershipBase.eq_dec, Proofs.MembershipKey.v16_1, hlt]

end sui_zk_membership_specs.Key_Proofs
export sui_zk_membership_specs.Key_Proofs (migrate_to_current_correct)

