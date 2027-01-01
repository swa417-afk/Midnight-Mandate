"""VCP-TSM-0.1.2: abstract verifier-continuity reference model.

This module models governance/state transitions only. It does not implement
cryptography, proof verification, Midnight ledger logic, or distributed atomicity.
Run tests with: python -m unittest discover -s tests -v
Run the small demonstration with: python vcp_tsm.py
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
import hashlib
import json
from typing import Dict, FrozenSet, Iterable, Mapping, Optional, Set, Tuple
from types import MappingProxyType


class State(str, Enum):
    NORMAL = "NORMAL"
    THREAT_IDENTIFIED = "THREAT_IDENTIFIED"
    CONTAINED = "CONTAINED"
    SHADOW_VERIFICATION = "SHADOW_VERIFICATION"
    EQUIVALENCE_ASSESSED = "EQUIVALENCE_ASSESSED"
    CUTOVER_IN_PROGRESS = "CUTOVER_IN_PROGRESS"
    RECOVERED = "RECOVERED"


class AdmissionDisposition(str, Enum):
    ACCEPT = "ACCEPT"
    REJECT = "REJECT"
    CONDITIONAL = "CONDITIONAL"
    ABSTAIN = "ABSTAIN"


class ObligationClass(str, Enum):
    UNRESOLVED = "UNRESOLVED"
    DISPUTED = "DISPUTED"
    SECURITY_QUALIFICATION_DEGRADED = "SECURITY_QUALIFICATION_DEGRADED"


class HistoricalClass(str, Enum):
    VALID_AT_ACCEPTANCE = "VALID_AT_ACCEPTANCE"
    HISTORICALLY_VERIFIABLE = "HISTORICALLY_VERIFIABLE"
    CURRENTLY_RECONFIRMABLE = "CURRENTLY_RECONFIRMABLE"
    SECURITY_QUALIFICATION_DEGRADED = "SECURITY_QUALIFICATION_DEGRADED"
    DISPUTED = "DISPUTED"
    UNRESOLVED = "UNRESOLVED"


@dataclass(frozen=True)
class VerifierProfile:
    """Abstract profile with the eight fields defined by VCP-TSM-0.1 §2.1."""

    S: str  # proof-system identifier and generation
    R: str  # application relation identifier and version
    C: str  # circuit / constraint-system identity
    T: str  # transcript construction and parameters
    K: str  # commitment and parameter profile
    A: str  # assumptions and security bounds
    B: str  # verifier implementation and build identity
    D: str  # deployment context and network identity

    @property
    def profile_id(self) -> str:
        payload = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ProofOutcome:
    """Synthetic test result only; these booleans are not real proof checks."""

    old_verifier_accepts: bool
    new_verifier_accepts: bool

    @property
    def disagreement(self) -> bool:
        return self.old_verifier_accepts != self.new_verifier_accepts


@dataclass
class Obligation:
    obligation_id: str
    transaction_id: str
    origin_profile_id: str
    origin_epoch: int
    classification: ObligationClass = ObligationClass.UNRESOLVED
    classification_evidence: Tuple[str, ...] = ()

    @property
    def identity(self) -> Tuple[str, str, str, int]:
        """Stable full identity: obligation, transaction, profile, origin epoch."""
        return (self.obligation_id, self.transaction_id, self.origin_profile_id, self.origin_epoch)


@dataclass(frozen=True)
class ResolutionRecord:
    obligation_id: str
    transaction_id: str
    origin_profile_id: str
    origin_epoch: int
    evidence_id: str
    authority_id: str


@dataclass
class TransactionRecord:
    transaction_id: str
    profile_id: str
    accepted_epoch: int
    acceptance_record_id: str
    accepted: bool = True
    in_flight: bool = True
    committed: bool = False
    classifications: Set[HistoricalClass] = field(default_factory=set)
    obligation_ids: Set[str] = field(default_factory=set)
    synthetic_outcome: Optional[ProofOutcome] = None
    current_reconfirmation_profile_id: Optional[str] = None


@dataclass(frozen=True)
class AdmissionRecord:
    record_id: str
    profile_id: str
    relation_id: str
    activation_epoch: int
    disposition: AdmissionDisposition
    relation_equivalent: bool
    privacy_assessed: bool
    soundness_assessed: bool
    implementation_assessed: bool
    carried_obligation_identities: Tuple[Tuple[str, str, str, int], ...]
    acknowledged_disputed_ids: Tuple[str, ...]
    authority_id: str
    immutable: bool = True

    @property
    def evidence_complete(self) -> bool:
        return (
            self.relation_equivalent
            and self.privacy_assessed
            and self.soundness_assessed
            and self.implementation_assessed
        )


@dataclass(frozen=True)
class TransitionRecord:
    sequence: int
    event: str
    previous_state: State
    next_state: State
    epoch_before: int
    epoch_after: int
    active_profiles_before: Tuple[str, ...]
    active_profiles_after: Tuple[str, ...]
    open_obligations_before: Tuple[str, ...]
    open_obligations_after: Tuple[str, ...]
    authority_id: str


class ProtocolError(RuntimeError):
    """Raised when a proposed transition violates the abstract specification."""


class ContinuityModel:
    """Deterministic abstract model for VCP-TSM-0.1.2.

    migration_authority_id and recovery_authority_id are explicit model inputs.
    Their security is NOT established by this model; §10 leaves their real
    trust architecture open.
    """

    def __init__(
        self,
        initial_profile: VerifierProfile,
        migration_authority_id: str,
        recovery_authority_id: str,
        genesis_authority_id: str = "GENESIS_AUTHORITY",
    ) -> None:
        if not all((migration_authority_id, recovery_authority_id, genesis_authority_id)):
            raise ValueError("authority identifiers must be non-empty")
        self.state = State.NORMAL
        self.epoch = 0
        self.active_profiles: Set[str] = {initial_profile.profile_id}
        self.historical_profiles: Set[str] = {initial_profile.profile_id}
        self.profiles: Dict[str, VerifierProfile] = {initial_profile.profile_id: initial_profile}
        self.profile_activation_epoch: Dict[str, int] = {initial_profile.profile_id: 0}
        # Retained immutable historical verifier sets, distinct from active_profiles.
        # This is the executable counterpart of HistoricalV_e in the specification.
        self._historical_verifier_sets: Dict[int, FrozenSet[str]] = {
            0: frozenset({initial_profile.profile_id})
        }
        self.migration_authority_id = migration_authority_id
        self.recovery_authority_id = recovery_authority_id
        self.obligations: Dict[str, Obligation] = {}
        self.resolution_records: Dict[str, ResolutionRecord] = {}
        self.transactions: Dict[str, TransactionRecord] = {}
        self.admission_records: Dict[str, AdmissionRecord] = {}
        self.lost_admission_records: Set[str] = set()
        self.transition_log: list[TransitionRecord] = []
        self.propagation_record_ids: Set[str] = set()
        self.impacted_profiles: Set[str] = set()
        self.candidate_profile_id: Optional[str] = None
        self.assessment_record_id: Optional[str] = None
        self.cutover_authorized = False
        self.candidate_relation_clear = False
        self._cutover_progress: Tuple[str, ...] = ()

        # Genesis is an explicit model axiom, not evidence of an actual deployment.
        genesis_id = f"GENESIS:{initial_profile.profile_id}"
        self.admission_records[genesis_id] = AdmissionRecord(
            record_id=genesis_id,
            profile_id=initial_profile.profile_id,
            relation_id=initial_profile.R,
            activation_epoch=0,
            disposition=AdmissionDisposition.ACCEPT,
            relation_equivalent=True,
            privacy_assessed=True,
            soundness_assessed=True,
            implementation_assessed=True,
            carried_obligation_identities=(),
            acknowledged_disputed_ids=(),
            authority_id=genesis_authority_id,
        )
        self.profile_admission_record: Dict[str, str] = {
            initial_profile.profile_id: genesis_id
        }

    @property
    def historical_verifier_sets(self) -> Mapping[int, FrozenSet[str]]:
        """Read-only view of retained per-epoch verifier sets (HistoricalV_e)."""
        return MappingProxyType(self._historical_verifier_sets)

    @property
    def open_obligations(self) -> Dict[str, Obligation]:
        return self.obligations

    def _snapshot_open(self) -> Dict[str, Tuple[str, str, str, int]]:
        return {oid: obligation.identity for oid, obligation in self.obligations.items()}

    def _check_obligation_preservation(
        self,
        before: Mapping[str, Tuple[str, str, str, int]],
        after: Mapping[str, Tuple[str, str, str, int]],
    ) -> None:
        """INV-01: each prior obligation remains open with identity preserved,
        or has an evidence-supported resolution record with the same identity.
        Reclassification within the open set is allowed.
        """
        for oid, identity in before.items():
            if oid in after:
                if after[oid] != identity:
                    raise ProtocolError(f"obligation identity mutated: {oid}")
                continue
            resolution = self.resolution_records.get(oid)
            if resolution is None:
                raise ProtocolError(f"obligation disappeared without resolution: {oid}")
            resolved_identity = (
                resolution.obligation_id,
                resolution.transaction_id,
                resolution.origin_profile_id,
                resolution.origin_epoch,
            )
            if resolved_identity != identity or not resolution.evidence_id or not resolution.authority_id:
                raise ProtocolError(f"invalid resolution record for obligation: {oid}")

    def _log_transition(
        self,
        event: str,
        previous_state: State,
        previous_epoch: int,
        previous_profiles: Set[str],
        previous_open: Mapping[str, Tuple[str, str, str, int]],
        authority_id: str,
    ) -> None:
        current_open = self._snapshot_open()
        self._check_obligation_preservation(previous_open, current_open)
        self.transition_log.append(
            TransitionRecord(
                sequence=len(self.transition_log) + 1,
                event=event,
                previous_state=previous_state,
                next_state=self.state,
                epoch_before=previous_epoch,
                epoch_after=self.epoch,
                active_profiles_before=tuple(sorted(previous_profiles)),
                active_profiles_after=tuple(sorted(self.active_profiles)),
                open_obligations_before=tuple(sorted(previous_open)),
                open_obligations_after=tuple(sorted(current_open)),
                authority_id=authority_id,
            )
        )
        self.assert_invariants()

    def _transition(self, event: str, next_state: State, authority_id: str) -> None:
        previous_state = self.state
        previous_epoch = self.epoch
        previous_profiles = set(self.active_profiles)
        previous_open = self._snapshot_open()
        self.state = next_state
        self._log_transition(
            event, previous_state, previous_epoch, previous_profiles, previous_open, authority_id
        )
        self.assert_invariants()

    def add_obligation(self, obligation_id: str, transaction_id: str) -> None:
        tx = self.transactions.get(transaction_id)
        if tx is None:
            raise ProtocolError("obligation requires a known transaction")
        if obligation_id in self.obligations or obligation_id in self.resolution_records:
            raise ProtocolError("obligation identifier must be unique")
        self.obligations[obligation_id] = Obligation(
            obligation_id=obligation_id,
            transaction_id=transaction_id,
            origin_profile_id=tx.profile_id,
            origin_epoch=tx.accepted_epoch,
        )
        tx.obligation_ids.add(obligation_id)
        self.assert_invariants()

    def reclassify_obligation(
        self, obligation_id: str, classification: ObligationClass, evidence_id: str
    ) -> None:
        if not evidence_id:
            raise ProtocolError("reclassification requires an evidence reference")
        obligation = self.obligations.get(obligation_id)
        if obligation is None:
            raise ProtocolError("only open obligations can be reclassified")
        if classification not in {
            ObligationClass.UNRESOLVED,
            ObligationClass.DISPUTED,
            ObligationClass.SECURITY_QUALIFICATION_DEGRADED,
        }:
            raise ProtocolError("unsupported open-obligation classification")
        before = self._snapshot_open()
        obligation.classification = classification
        obligation.classification_evidence += (evidence_id,)
        self._check_obligation_preservation(before, self._snapshot_open())
        self.assert_invariants()

    def resolve_obligation(
        self, obligation_id: str, evidence_id: str, authority_id: str
    ) -> None:
        if not evidence_id or not authority_id:
            raise ProtocolError("resolution requires evidence and authority")
        obligation = self.obligations.get(obligation_id)
        if obligation is None:
            raise ProtocolError("unknown or already resolved obligation")
        before = self._snapshot_open()
        self.resolution_records[obligation_id] = ResolutionRecord(
            obligation_id=obligation_id,
            transaction_id=obligation.transaction_id,
            origin_profile_id=obligation.origin_profile_id,
            origin_epoch=obligation.origin_epoch,
            evidence_id=evidence_id,
            authority_id=authority_id,
        )
        del self.obligations[obligation_id]
        if not any(o.transaction_id == obligation.transaction_id for o in self.obligations.values()):
            tx = self.transactions.get(obligation.transaction_id)
            if tx is not None:
                tx.classifications.discard(HistoricalClass.UNRESOLVED)
        self._check_obligation_preservation(before, self._snapshot_open())
        self.assert_invariants()

    def accept_transaction(self, transaction_id: str, in_flight: bool = True) -> TransactionRecord:
        if self.state != State.NORMAL:
            raise ProtocolError("new transaction acceptance is paused outside NORMAL")
        if transaction_id in self.transactions:
            raise ProtocolError("transaction identifier must be unique")
        if len(self.active_profiles) != 1:
            raise ProtocolError("reference model expects one authorizing profile per epoch")
        profile_id = next(iter(self.active_profiles))
        record_id = self.profile_admission_record[profile_id]
        if record_id in self.lost_admission_records:
            raise ProtocolError("active profile admission record is unavailable")
        tx = TransactionRecord(
            transaction_id=transaction_id,
            profile_id=profile_id,
            accepted_epoch=self.epoch,
            acceptance_record_id=record_id,
            in_flight=in_flight,
        )
        self.transactions[transaction_id] = tx
        self.assert_invariants()
        return tx

    def classify_transaction(
        self, transaction_id: str, classification: HistoricalClass,
        synthetic_current_accepts: Optional[bool] = None,
        verifying_profile_id: Optional[str] = None,
    ) -> None:
        """Add an orthogonal historical classification without changing global state."""
        tx = self.transactions.get(transaction_id)
        if tx is None:
            raise ProtocolError("unknown transaction")
        if classification == HistoricalClass.VALID_AT_ACCEPTANCE:
            if not self.historical_valid(tx.transaction_id):
                raise ProtocolError("historical acceptance predicate is not satisfied")
        elif classification == HistoricalClass.HISTORICALLY_VERIFIABLE:
            if tx.profile_id not in self.historical_profiles or not self.historical_valid(tx.transaction_id):
                raise ProtocolError("historical verification profile/record is unavailable")
        elif classification == HistoricalClass.CURRENTLY_RECONFIRMABLE:
            verifier_id = verifying_profile_id
            if verifier_id is None and len(self.active_profiles) == 1:
                verifier_id = next(iter(self.active_profiles))
            if verifier_id not in self.active_profiles or synthetic_current_accepts is not True:
                raise ProtocolError("current reconfirmation requires the active verifier and positive synthetic result")
            tx.current_reconfirmation_profile_id = verifier_id
        elif classification == HistoricalClass.SECURITY_QUALIFICATION_DEGRADED:
            if tx.profile_id not in self.impacted_profiles:
                raise ProtocolError("profile has not been marked as security-impacted")
        elif classification == HistoricalClass.DISPUTED:
            has_disputed_obligation = any(
                o.transaction_id == transaction_id
                and o.classification == ObligationClass.DISPUTED
                for o in self.obligations.values()
            )
            synthetic_disagreement = (
                tx.synthetic_outcome is not None and tx.synthetic_outcome.disagreement
            )
            if not (has_disputed_obligation or synthetic_disagreement):
                raise ProtocolError("DISPUTED requires a recorded evidence or verifier conflict")
        elif classification == HistoricalClass.UNRESOLVED:
            if not any(o.transaction_id == transaction_id for o in self.obligations.values()):
                raise ProtocolError("UNRESOLVED requires an open obligation")
        tx.classifications.add(classification)
        self.assert_invariants()

    def _has_retained_acceptance_record(self, tx: TransactionRecord) -> bool:
        record = self.admission_records.get(tx.acceptance_record_id)
        return (
            tx.accepted
            and record is not None
            and tx.acceptance_record_id not in self.lost_admission_records
            and record.profile_id == tx.profile_id
            and record.disposition == AdmissionDisposition.ACCEPT
            and record.activation_epoch == tx.accepted_epoch
            and tx.profile_id in self.historical_profiles
            # HistoricalV_e is retained independently of the current active set.
            and tx.profile_id in self.historical_verifier_sets.get(tx.accepted_epoch, frozenset())
        )

    def historical_valid(self, transaction_id: str) -> bool:
        """Evaluate the historical-acceptance predicate, not current authorization.

        This checks retained model records and obligation accounting. It does not
        rerun a cryptographic verifier or establish real-world proof validity.
        """
        tx = self.transactions.get(transaction_id)
        if tx is None or not self._has_retained_acceptance_record(tx):
            return False
        for oid in tx.obligation_ids:
            if oid in self.obligations:
                obligation = self.obligations[oid]
                if obligation.identity != (oid, tx.transaction_id, tx.profile_id, tx.accepted_epoch):
                    return False
            elif oid in self.resolution_records:
                resolution = self.resolution_records[oid]
                if (resolution.obligation_id, resolution.transaction_id, resolution.origin_profile_id, resolution.origin_epoch) != (
                    oid, tx.transaction_id, tx.profile_id, tx.accepted_epoch
                ):
                    return False
            else:
                return False
        return True

    def report_threat(self, impacted_profile_ids: Iterable[str], report_id: str) -> None:
        """Mark affected transaction and open-obligation classifications immediately.

        The degradation trigger is acceptance of this authenticated threat report,
        not later propagation or cutover.
        """
        if self.state not in {State.NORMAL} or not report_id:
            raise ProtocolError("threat report requires NORMAL and a non-empty report id")
        # The call represents an upstream-accepted threat report. This model does
        # not authenticate the reporter or verify report signatures (see NOT_RUN).
        impacted = set(impacted_profile_ids)
        if not impacted or not impacted.issubset(self.historical_profiles):
            raise ProtocolError("threat must identify known verifier profiles")
        self.impacted_profiles.update(impacted)
        for obligation in list(self.obligations.values()):
            if obligation.origin_profile_id in impacted:
                self.reclassify_obligation(
                    obligation.obligation_id,
                    ObligationClass.SECURITY_QUALIFICATION_DEGRADED,
                    f"threat:{report_id}",
                )
        for tx in self.transactions.values():
            if tx.profile_id in impacted:
                tx.classifications.add(HistoricalClass.SECURITY_QUALIFICATION_DEGRADED)
        self._transition("THREAT_REPORTED", State.THREAT_IDENTIFIED, report_id)

    def contain(self, authority_id: str, containment_record_id: str) -> None:
        if self.state != State.THREAT_IDENTIFIED:
            raise ProtocolError("containment requires THREAT_IDENTIFIED")
        if authority_id != self.migration_authority_id or not containment_record_id:
            raise ProtocolError("containment authority/record invalid")
        self._transition("CONTAINMENT_APPROVED", State.CONTAINED, authority_id)

    def start_shadow_verification(self, candidate: VerifierProfile, evaluation_id: str) -> None:
        if self.state != State.CONTAINED or not evaluation_id:
            raise ProtocolError("shadow verification requires CONTAINED and an evaluation id")
        if candidate.profile_id in self.historical_profiles:
            raise ProtocolError("candidate profile must be a new profile generation")
        self.profiles[candidate.profile_id] = candidate
        self.candidate_profile_id = candidate.profile_id
        self._transition("SHADOW_VERIFICATION_STARTED", State.SHADOW_VERIFICATION, evaluation_id)

    def assess_equivalence(
        self,
        *,
        relation_equivalent: bool,
        privacy_assessed: bool,
        soundness_assessed: bool,
        implementation_assessed: bool,
        authority_id: str,
        assessment_id: str,
        proof_outcomes: Optional[Mapping[str, ProofOutcome]] = None,
        disposition_override: Optional[AdmissionDisposition] = None,
    ) -> AdmissionRecord:
        if self.state != State.SHADOW_VERIFICATION or self.candidate_profile_id is None:
            raise ProtocolError("equivalence assessment requires SHADOW_VERIFICATION")
        if authority_id != self.migration_authority_id or not assessment_id:
            raise ProtocolError("assessment authority/identifier invalid")
        outcomes = dict(proof_outcomes or {})
        for txid, outcome in outcomes.items():
            tx = self.transactions.get(txid)
            if tx is None:
                raise ProtocolError(f"synthetic outcome references unknown transaction: {txid}")
            tx.synthetic_outcome = outcome
            if outcome.disagreement:
                tx.classifications.add(HistoricalClass.DISPUTED)
                for obligation in list(self.obligations.values()):
                    if obligation.transaction_id == txid:
                        self.reclassify_obligation(
                            obligation.obligation_id,
                            ObligationClass.DISPUTED,
                            f"disagreement:{assessment_id}",
                        )
        disputed_ids = tuple(sorted(
            oid for oid, obligation in self.obligations.items()
            if obligation.classification == ObligationClass.DISPUTED
        ))
        carried = tuple(sorted(
            (oid, ob.transaction_id, ob.origin_profile_id, ob.origin_epoch)
            for oid, ob in self.obligations.items()
        ))
        complete = all((relation_equivalent, privacy_assessed, soundness_assessed, implementation_assessed))
        if disposition_override is not None:
            disposition = disposition_override
        else:
            disposition = AdmissionDisposition.ACCEPT if complete else AdmissionDisposition.REJECT
        # Disputed obligations do not automatically block cutover. The admission
        # record must acknowledge every disputed ID; a relation-critical dispute
        # blocks through relation_equivalent=False.
        candidate = self.profiles[self.candidate_profile_id]
        record = AdmissionRecord(
            record_id=assessment_id,
            profile_id=self.candidate_profile_id,
            relation_id=candidate.R,
            activation_epoch=self.epoch + 1,
            disposition=disposition,
            relation_equivalent=relation_equivalent,
            privacy_assessed=privacy_assessed,
            soundness_assessed=soundness_assessed,
            implementation_assessed=implementation_assessed,
            carried_obligation_identities=carried,
            acknowledged_disputed_ids=disputed_ids,
            authority_id=authority_id,
        )
        if assessment_id in self.admission_records:
            raise ProtocolError("admission record id must be unique")
        self.admission_records[assessment_id] = record
        self.assessment_record_id = assessment_id
        self.candidate_relation_clear = relation_equivalent
        self._transition("EQUIVALENCE_ASSESSED", State.EQUIVALENCE_ASSESSED, authority_id)
        return record

    def _admission_guard(self) -> bool:
        if self.assessment_record_id is None or self.candidate_profile_id is None:
            return False
        record = self.admission_records.get(self.assessment_record_id)
        if record is None or self.assessment_record_id in self.lost_admission_records:
            return False
        if record.disposition != AdmissionDisposition.ACCEPT or not record.evidence_complete:
            return False
        if record.activation_epoch != self.epoch + 1:
            return False
        if record.profile_id != self.candidate_profile_id:
            return False
        candidate = self.profiles[self.candidate_profile_id]
        if record.relation_id != candidate.R or not self.candidate_relation_clear:
            return False
        current = {
            (oid, ob.transaction_id, ob.origin_profile_id, ob.origin_epoch)
            for oid, ob in self.obligations.items()
        }
        admitted = set(record.carried_obligation_identities)
        if not current.issubset(admitted):
            return False
        current_disputed = {
            oid for oid, ob in self.obligations.items()
            if ob.classification == ObligationClass.DISPUTED
        }
        if not current_disputed.issubset(set(record.acknowledged_disputed_ids)):
            return False
        return True

    def begin_cutover(self, authority_id: str, authorization_record_id: str) -> None:
        if self.state != State.EQUIVALENCE_ASSESSED:
            raise ProtocolError("cutover requires EQUIVALENCE_ASSESSED")
        if authority_id != self.migration_authority_id or not authorization_record_id:
            raise ProtocolError("cutover authority/authorization record invalid")
        if not self._admission_guard():
            raise ProtocolError("AdmissionRecord(P_new,e+1)=ACCEPT and preservation guards must hold")
        self.cutover_authorized = True
        # V_active(e) and epoch remain unchanged until commit.
        self._transition("CUTOVER_AUTHORIZED_AND_STARTED", State.CUTOVER_IN_PROGRESS, authority_id)

    def commit_cutover(self, commit_record_id: str) -> None:
        if self.state != State.CUTOVER_IN_PROGRESS or not self.cutover_authorized:
            raise ProtocolError("cutover commit requires an authorized in-progress transition")
        if not commit_record_id:
            raise ProtocolError("cutover commit record is required")
        if not self._admission_guard():
            raise ProtocolError("admission or obligation snapshot changed during cutover")
        previous_state = self.state
        previous_epoch = self.epoch
        previous_profiles = set(self.active_profiles)
        previous_open = self._snapshot_open()
        candidate_id = self.candidate_profile_id
        assert candidate_id is not None
        self.epoch += 1
        self.active_profiles = {candidate_id}
        self.historical_profiles.add(candidate_id)
        self.profile_activation_epoch[candidate_id] = self.epoch
        self._historical_verifier_sets[self.epoch] = frozenset(self.active_profiles)
        self.profile_admission_record[candidate_id] = self.assessment_record_id  # type: ignore[assignment]
        self._cutover_progress = (commit_record_id,)
        self.state = State.RECOVERED
        self._log_transition(
            "CUTOVER_COMMITTED", previous_state, previous_epoch,
            previous_profiles, previous_open, self.migration_authority_id
        )

    def interrupt_cutover(
        self, recovery_authority_id: str, interruption_record_id: str,
        completed_steps: Iterable[str] = (),
    ) -> None:
        if self.state != State.CUTOVER_IN_PROGRESS:
            raise ProtocolError("interruption handling requires CUTOVER_IN_PROGRESS")
        if recovery_authority_id != self.recovery_authority_id or not interruption_record_id:
            raise ProtocolError("recovery authority per §10/record invalid")
        self._cutover_progress = tuple(completed_steps)
        self.cutover_authorized = False
        # The abstract model has a single atomic activation point: before commit,
        # V_active(e) and epoch remain unchanged. Distributed partial-commit behavior is NOT_RUN.
        self._transition("CUTOVER_INTERRUPTED", State.CONTAINED, recovery_authority_id)

    def abort_candidate(self, authority_id: str, abort_record_id: str) -> None:
        if self.state not in {State.SHADOW_VERIFICATION, State.EQUIVALENCE_ASSESSED}:
            raise ProtocolError("candidate abort requires shadow or assessed state")
        if authority_id != self.migration_authority_id or not abort_record_id:
            raise ProtocolError("candidate abort authority/record invalid")
        self._transition("CANDIDATE_REJECTED_OR_ABORTED", State.CONTAINED, authority_id)
        self.candidate_profile_id = None
        self.assessment_record_id = None
        self.cutover_authorized = False

    def finish_recovery(self, authority_id: str, consistency_record_id: str) -> None:
        if self.state != State.RECOVERED:
            raise ProtocolError("recovery completion requires RECOVERED")
        if authority_id != self.recovery_authority_id or not consistency_record_id:
            raise ProtocolError("recovery authority per §8/consistency record invalid")
        self._transition("RECOVERY_CONSISTENCY_CONFIRMED", State.NORMAL, authority_id)
        self.candidate_profile_id = None
        self.assessment_record_id = None
        self.cutover_authorized = False
        self.impacted_profiles.clear()

    def propagate_in_flight(self, transaction_id: str, propagation_record_id: str) -> None:
        """Apply an already-accepted transaction under its original epoch.

        This does not re-authorize the transaction under the current verifier set.
        It relies on the retained original acceptance record and exactly-once
        propagation record. Modelled state can be RECOVERED or NORMAL.
        """
        if self.state not in {State.RECOVERED, State.NORMAL}:
            raise ProtocolError("in-flight propagation waits for a stable post-transition state")
        tx = self.transactions.get(transaction_id)
        if tx is None or not tx.in_flight or tx.committed:
            raise ProtocolError("transaction is not an uncommitted in-flight item")
        if not propagation_record_id:
            raise ProtocolError("propagation record is required")
        if propagation_record_id in self.propagation_record_ids:
            raise ProtocolError("propagation record must be globally unique")
        if not self.historical_valid(transaction_id):
            raise ProtocolError("original epoch acceptance/obligation predicate is unavailable")
        # No check against current active_profiles: the accepted transaction is
        # attributed to its original profile and epoch, not re-authorized at e+1.
        tx.classifications.add(HistoricalClass.VALID_AT_ACCEPTANCE)
        tx.classifications.add(HistoricalClass.HISTORICALLY_VERIFIABLE)
        if tx.profile_id in self.impacted_profiles:
            tx.classifications.add(HistoricalClass.SECURITY_QUALIFICATION_DEGRADED)
        if any(o.transaction_id == transaction_id for o in self.obligations.values()):
            tx.classifications.add(HistoricalClass.UNRESOLVED)
        tx.in_flight = False
        tx.committed = True
        self.propagation_record_ids.add(propagation_record_id)
        self.assert_invariants()

    def mark_admission_record_unavailable(self, record_id: str) -> None:
        """Simulate retention loss; loss of a relied-on admission record is containment."""
        if record_id not in self.admission_records:
            raise ProtocolError("unknown admission record")
        self.lost_admission_records.add(record_id)
        self.cutover_authorized = False
        if self.state != State.CONTAINED:
            # Emergency fail-closed edge: a relied-on admission record becoming
            # unavailable forces containment from any non-CONTAINED state.
            self._transition("ADMISSION_RECORD_LOSS_FAIL_CLOSED", State.CONTAINED, "RETENTION_FAILURE")
        else:
            self.assert_invariants()

    def assert_invariants(self) -> None:
        # INV-01: all open obligations have stable full identity; resolved records retain it.
        for oid, obligation in self.obligations.items():
            if oid != obligation.obligation_id or obligation.identity[0] != oid:
                raise ProtocolError("obligation map key/identity mismatch")
            if oid in self.resolution_records:
                raise ProtocolError("obligation is both open and resolved")
        for oid, resolution in self.resolution_records.items():
            if oid != resolution.obligation_id or not resolution.evidence_id or not resolution.authority_id:
                raise ProtocolError("invalid resolution record")
        # INV-02: any non-genesis active profile has an accepted record for this epoch.
        for profile_id in self.active_profiles:
            record_id = self.profile_admission_record.get(profile_id)
            record = self.admission_records.get(record_id or "")
            if record is None or record_id in self.lost_admission_records:
                if self.state == State.CONTAINED:
                    # Last-known active set is retained as history, but it cannot
                    # authorize new work while the relied-on record is unavailable.
                    continue
                raise ProtocolError("active verifier lacks retained admission record")
            if record.disposition != AdmissionDisposition.ACCEPT:
                raise ProtocolError("active verifier lacks ACCEPT disposition")
            if record.profile_id != profile_id or record.activation_epoch != self.epoch:
                raise ProtocolError("active verifier admission record is not bound to current profile/epoch")
        if self.state == State.CUTOVER_IN_PROGRESS and self.epoch not in self.historical_verifier_sets:
            raise ProtocolError("cutover has no committed prior epoch")
        if frozenset(self.active_profiles) != self.historical_verifier_sets.get(self.epoch):
            raise ProtocolError("active verifier set does not match retained current-epoch set")
        for epoch, profiles in self.historical_verifier_sets.items():
            if not profiles or not profiles.issubset(self.historical_profiles):
                raise ProtocolError(f"invalid historical verifier set for epoch {epoch}")


def demo_profiles() -> Tuple[VerifierProfile, VerifierProfile]:
    old = VerifierProfile("HALO2", "shielded-ledger-r1", "circuit-r1", "transcript-r1",
                          "commit-r1", "assumptions-r1", "build-old", "midnight-testnet")
    new = VerifierProfile("STARK-CANDIDATE", "shielded-ledger-r1", "relation-map-r1",
                          "transcript-r2", "commit-r2", "assumptions-r2",
                          "build-new", "midnight-testnet")
    return old, new


def run_demo() -> None:
    old, new = demo_profiles()
    model = ContinuityModel(old, "MIGRATION_AUTH", "RECOVERY_AUTH")
    tx = model.accept_transaction("tx-inflight-001", in_flight=True)
    model.add_obligation("obl-001", tx.transaction_id)
    model.report_threat({old.profile_id}, "threat-001")
    model.contain("MIGRATION_AUTH", "containment-001")
    model.start_shadow_verification(new, "evaluation-001")
    model.assess_equivalence(
        relation_equivalent=True, privacy_assessed=True, soundness_assessed=True,
        implementation_assessed=True, authority_id="MIGRATION_AUTH",
        assessment_id="admission-001",
    )
    model.begin_cutover("MIGRATION_AUTH", "cutover-auth-001")
    model.commit_cutover("commit-001")
    model.propagate_in_flight("tx-inflight-001", "propagation-001")
    model.finish_recovery("RECOVERY_AUTH", "consistency-001")
    model.assert_invariants()
    print(json.dumps({
        "state": model.state.value,
        "epoch": model.epoch,
        "active_profiles": sorted(model.active_profiles),
        "historical_verifier_sets": {
            str(epoch): sorted(profile_ids)
            for epoch, profile_ids in model.historical_verifier_sets.items()
        },
        "historical_acceptance_valid": model.historical_valid("tx-inflight-001"),
        "inflight_transaction_classifications": sorted(c.value for c in model.transactions["tx-inflight-001"].classifications),
        "open_obligations": sorted(model.open_obligations),
        "transition_count": len(model.transition_log),
        "cryptographic_verification": "NOT_IMPLEMENTED",
        "midnight_ledger_integration": "NOT_RUN",
    }, indent=2))


if __name__ == "__main__":
    run_demo()
