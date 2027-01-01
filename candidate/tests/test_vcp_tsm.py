"""Deterministic tests for the abstract VCP-TSM-0.1.2 reference model."""
import unittest

from vcp_tsm import (
    AdmissionDisposition,
    ContinuityModel,
    HistoricalClass,
    ObligationClass,
    ProofOutcome,
    ProtocolError,
    State,
    demo_profiles,
)


MIGRATION = "MIGRATION_AUTH"
RECOVERY = "RECOVERY_AUTH"


class ContinuityModelTests(unittest.TestCase):
    def setUp(self):
        self.old, self.new = demo_profiles()
        self.model = ContinuityModel(self.old, MIGRATION, RECOVERY)
        self.model.assert_invariants()

    def _mutate(self, method, *args, **kwargs):
        """Run one mutating operation, then check global invariants immediately."""
        result = method(*args, **kwargs)
        self.model.assert_invariants()
        return result

    def _prepare_candidate(self, proof_outcomes=None, relation_equivalent=True):
        self._mutate(self.model.report_threat, {self.old.profile_id}, "threat")
        self._mutate(self.model.contain, MIGRATION, "containment")
        self._mutate(self.model.start_shadow_verification, self.new, "evaluation")
        return self._mutate(
            self.model.assess_equivalence,
            relation_equivalent=relation_equivalent,
            privacy_assessed=True,
            soundness_assessed=True,
            implementation_assessed=True,
            authority_id=MIGRATION,
            assessment_id="admission",
            proof_outcomes=proof_outcomes,
        )

    def test_T01_old_accepts_new_rejects_is_carried_as_nonblocking_dispute(self):
        tx = self._mutate(self.model.accept_transaction, "tx-disagreement")
        self._mutate(self.model.add_obligation, "obligation-disputed", tx.transaction_id)
        record = self._prepare_candidate(
            proof_outcomes={tx.transaction_id: ProofOutcome(True, False)}
        )
        self.assertEqual(record.disposition, AdmissionDisposition.ACCEPT)
        # The obligation remains open and is actually reclassified DISPUTED.
        self.assertIn("obligation-disputed", self.model.open_obligations)
        self.assertEqual(
            self.model.open_obligations["obligation-disputed"].classification,
            ObligationClass.DISPUTED,
        )
        # The successor acknowledges this exact inherited obligation identity.
        self.assertIn("obligation-disputed", record.acknowledged_disputed_ids)
        self.assertIn(
            HistoricalClass.DISPUTED,
            self.model.transactions[tx.transaction_id].classifications,
        )
        self._mutate(self.model.begin_cutover, MIGRATION, "cutover-auth")
        self.assertEqual(self.model.state, State.CUTOVER_IN_PROGRESS)

    def test_T02_relation_critical_disagreement_rejects_candidate(self):
        tx = self._mutate(self.model.accept_transaction, "tx-critical")
        self._mutate(self.model.add_obligation, "obligation-critical", tx.transaction_id)
        record = self._prepare_candidate(
            proof_outcomes={tx.transaction_id: ProofOutcome(True, False)},
            relation_equivalent=False,
        )
        self.assertEqual(record.disposition, AdmissionDisposition.REJECT)
        with self.assertRaises(ProtocolError):
            self.model.begin_cutover(MIGRATION, "cutover-auth")
        self.model.assert_invariants()
        self._mutate(self.model.abort_candidate, MIGRATION, "abort")
        self.assertEqual(self.model.state, State.CONTAINED)

    def test_T03_interrupted_cutover_preserves_old_epoch_and_obligation(self):
        tx = self._mutate(self.model.accept_transaction, "tx-interrupted")
        self._mutate(self.model.add_obligation, "obligation-open", tx.transaction_id)
        self._prepare_candidate()
        self._mutate(self.model.begin_cutover, MIGRATION, "cutover-auth")
        self._mutate(
            self.model.interrupt_cutover,
            RECOVERY,
            "interruption",
            completed_steps=("prepare",),
        )
        self.assertEqual(self.model.state, State.CONTAINED)
        self.assertEqual(self.model.epoch, 0)
        self.assertEqual(self.model.active_profiles, {self.old.profile_id})
        self.assertIn("obligation-open", self.model.open_obligations)

    def test_T04_inflight_transaction_propagates_after_cutover_under_original_profile_epoch(self):
        tx = self._mutate(self.model.accept_transaction, "tx-inflight", in_flight=True)
        self._mutate(self.model.add_obligation, "obligation-1", tx.transaction_id)
        # Degradation is applied immediately when the threat report is accepted.
        self._mutate(self.model.report_threat, {self.old.profile_id}, "threat")
        self.assertIn(
            HistoricalClass.SECURITY_QUALIFICATION_DEGRADED,
            tx.classifications,
            "threat report must classify affected transactions immediately",
        )
        self.assertEqual(
            self.model.open_obligations["obligation-1"].classification,
            ObligationClass.SECURITY_QUALIFICATION_DEGRADED,
            "threat report must reclassify affected open obligations immediately",
        )
        self._mutate(self.model.contain, MIGRATION, "containment")
        self._mutate(self.model.start_shadow_verification, self.new, "evaluation")
        # A non-relation-critical dispute is an inherited open obligation.
        self._mutate(
            self.model.reclassify_obligation,
            "obligation-1",
            ObligationClass.DISPUTED,
            "case-file-1",
        )
        record = self._mutate(
            self.model.assess_equivalence,
            relation_equivalent=True,
            privacy_assessed=True,
            soundness_assessed=True,
            implementation_assessed=True,
            authority_id=MIGRATION,
            assessment_id="admission",
        )
        self.assertEqual(record.disposition, AdmissionDisposition.ACCEPT)
        self.assertIn("obligation-1", record.acknowledged_disputed_ids)
        self._mutate(
            self.model.classify_transaction, tx.transaction_id, HistoricalClass.DISPUTED
        )
        self._mutate(self.model.begin_cutover, MIGRATION, "cutover-auth")
        self.assertEqual(self.model.epoch, 0)  # activation is not yet committed
        self.assertEqual(self.model.active_profiles, {self.old.profile_id})
        self._mutate(self.model.commit_cutover, "commit")
        self.assertEqual(self.model.epoch, 1)
        self.assertEqual(self.model.active_profiles, {self.new.profile_id})
        self.assertEqual(
            self.model.historical_verifier_sets[0], frozenset({self.old.profile_id})
        )
        self.assertEqual(
            self.model.historical_verifier_sets[1], frozenset({self.new.profile_id})
        )
        with self.assertRaises(TypeError):
            self.model.historical_verifier_sets[0] = frozenset({self.new.profile_id})
        self.model.assert_invariants()
        self._mutate(self.model.propagate_in_flight, "tx-inflight", "propagation")
        tx_after = self.model.transactions["tx-inflight"]
        self.assertTrue(tx_after.committed)
        self.assertEqual(tx_after.accepted_epoch, 0)
        self.assertEqual(tx_after.profile_id, self.old.profile_id)
        self.assertIn(HistoricalClass.VALID_AT_ACCEPTANCE, tx_after.classifications)
        self.assertIn(HistoricalClass.HISTORICALLY_VERIFIABLE, tx_after.classifications)
        self.assertIn(HistoricalClass.SECURITY_QUALIFICATION_DEGRADED, tx_after.classifications)
        self.assertIn(HistoricalClass.UNRESOLVED, tx_after.classifications)
        self.assertIn("obligation-1", self.model.open_obligations)
        self.assertTrue(self.model.historical_valid("tx-inflight"))
        self._mutate(self.model.finish_recovery, RECOVERY, "consistency")
        self.assertEqual(self.model.state, State.NORMAL)

    def test_T05_obligation_reclassification_does_not_resolve_or_remove(self):
        tx = self._mutate(self.model.accept_transaction, "tx-obligation")
        self._mutate(self.model.add_obligation, "obl", tx.transaction_id)
        identity_before = self.model.open_obligations["obl"].identity
        self._mutate(
            self.model.reclassify_obligation, "obl", ObligationClass.DISPUTED, "evidence-1"
        )
        self.assertIn("obl", self.model.open_obligations)
        self.assertEqual(identity_before, self.model.open_obligations["obl"].identity)
        self._mutate(
            self.model.reclassify_obligation,
            "obl",
            ObligationClass.SECURITY_QUALIFICATION_DEGRADED,
            "evidence-2",
        )
        self.assertIn("obl", self.model.open_obligations)
        self._mutate(self.model.resolve_obligation, "obl", "resolution-evidence", "resolver-1")
        self.assertNotIn("obl", self.model.open_obligations)
        self.assertIn("obl", self.model.resolution_records)

    def test_T06_historical_classification_is_orthogonal_to_global_state(self):
        tx = self._mutate(self.model.accept_transaction, "tx-classify")
        state_before = self.model.state
        self._mutate(
            self.model.classify_transaction, tx.transaction_id, HistoricalClass.VALID_AT_ACCEPTANCE
        )
        self._mutate(
            self.model.classify_transaction,
            tx.transaction_id,
            HistoricalClass.HISTORICALLY_VERIFIABLE,
        )
        self.assertEqual(self.model.state, state_before)
        self.assertEqual(
            self.model.transactions[tx.transaction_id].classifications,
            {HistoricalClass.VALID_AT_ACCEPTANCE, HistoricalClass.HISTORICALLY_VERIFIABLE},
        )

    def test_T07_admission_record_loss_causes_containment(self):
        self._mutate(self.model.accept_transaction, "tx-record-lost")
        current_record = self.model.profile_admission_record[self.old.profile_id]
        self._mutate(self.model.mark_admission_record_unavailable, current_record)
        self.assertEqual(self.model.state, State.CONTAINED)
        self.assertFalse(self.model.historical_valid("tx-record-lost"))
        with self.assertRaises(ProtocolError):
            self.model.accept_transaction("tx-after-record-loss")
        self.model.assert_invariants()

    def test_T08_wrong_recovery_authority_cannot_interrupt_cutover(self):
        self._prepare_candidate()
        self._mutate(self.model.begin_cutover, MIGRATION, "cutover-auth")
        with self.assertRaises(ProtocolError):
            self.model.interrupt_cutover("WRONG_AUTH", "interruption")
        self.model.assert_invariants()
        self.assertEqual(self.model.state, State.CUTOVER_IN_PROGRESS)

    def test_T09_current_reconfirmation_is_by_active_successor_profile(self):
        tx = self._mutate(self.model.accept_transaction, "tx-reconfirm")
        self._prepare_candidate()
        self._mutate(self.model.begin_cutover, MIGRATION, "cutover-auth")
        self._mutate(self.model.commit_cutover, "commit")
        self._mutate(
            self.model.classify_transaction,
            tx.transaction_id,
            HistoricalClass.CURRENTLY_RECONFIRMABLE,
            synthetic_current_accepts=True,
            verifying_profile_id=self.new.profile_id,
        )
        self.assertIn(
            HistoricalClass.CURRENTLY_RECONFIRMABLE,
            self.model.transactions[tx.transaction_id].classifications,
        )
        self.assertEqual(
            self.model.transactions[tx.transaction_id].current_reconfirmation_profile_id,
            self.new.profile_id,
        )

    def test_T10_duplicate_propagation_record_is_rejected(self):
        tx1 = self._mutate(self.model.accept_transaction, "tx-prop-1")
        tx2 = self._mutate(self.model.accept_transaction, "tx-prop-2")
        # No migration needed: both are accepted in epoch zero.
        self._mutate(self.model.propagate_in_flight, tx1.transaction_id, "same-propagation-id")
        with self.assertRaises(ProtocolError):
            self.model.propagate_in_flight(tx2.transaction_id, "same-propagation-id")
        self.model.assert_invariants()

    def test_T11_shadow_verification_abort_returns_to_containment(self):
        self._mutate(self.model.report_threat, {self.old.profile_id}, "threat-abort")
        self._mutate(self.model.contain, MIGRATION, "containment-abort")
        self._mutate(self.model.start_shadow_verification, self.new, "evaluation-abort")
        self.assertEqual(self.model.state, State.SHADOW_VERIFICATION)
        self._mutate(self.model.abort_candidate, MIGRATION, "abort-from-shadow")
        self.assertEqual(self.model.state, State.CONTAINED)
        self.assertEqual(self.model.epoch, 0)
        self.assertEqual(self.model.active_profiles, {self.old.profile_id})


if __name__ == "__main__":
    unittest.main()
