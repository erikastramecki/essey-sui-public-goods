-- sui-lean:proof-source v1
import sui_zk_membership_specs.Key
import Proofs.MembershipKey

-- sui-lean:obligation-fingerprint v1 name=bump_epoch_needs_current_correct sha256=efd4f7f6a651745d1c2b1bc8976d12299ef317e0282929eb8aa31d0ac3b148a1
namespace sui_zk_membership_specs.Key_Proofs
set_option maxRecDepth 4096 in
set_option maxHeartbeats 8000000 in
set_option synthInstance.maxHeartbeats 4000000 in
set_option linter.unusedVariables false in
theorem bump_epoch_needs_current_correct (cap : _root_.sui_zk_membership.Membership.PassAdminCap) (key : (Mutation _root_.sui_zk_membership.Membership.PassKey)) : sui_zk_membership_specs.Key.bump_epoch_needs_current_correct cap key :=
  by
  unfold sui_zk_membership_specs.Key.bump_epoch_needs_current_correct
  intro hna
  have h : sui_zk_membership.Membership.bump_epoch.aborts cap key = .NoAbort := by
    revert hna
    unfold sui_zk_membership_specs.Key.bump_epoch_needs_current.aborts
    simp only [sui_zk_membership.Membership.code_version.aborts]
    cases sui_zk_membership.Membership.bump_epoch.aborts cap key <;> simp
  have hv := ((Proofs.MembershipKey.bump_epoch_returns_iff cap key).mp h).1
  unfold sui_zk_membership_specs.Key.bump_epoch_needs_current.ensures
  simp [sui_zk_membership.Membership.code_version, Proofs.MembershipKey.bump_epoch_val,
    Proofs.MembershipBase.eq_dec, Proofs.MembershipKey.v16_1, hv]

end sui_zk_membership_specs.Key_Proofs
export sui_zk_membership_specs.Key_Proofs (bump_epoch_needs_current_correct)

