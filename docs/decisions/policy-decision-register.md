# PS-0.1 High-Priority Policy Decision Register

**Overall status:** Accepted directions are in principle, not frozen.  
**Qualification status:** Not qualified for live deployment.

This register preserves the project owner's current directions and makes unresolved choices visible. An open item must not become an implicit implementation default.

| Area | Accepted or proposed default | Still open |
|---|---|---|
| Correction | Strict exception-first; confirmed payment alone does not post credit. | Whether to adopt a separately versioned retrospective extension, and which reliance conflicts it may resolve. |
| Option 1 | After independent no-effect adjudication, clear replacement exposure and credit the original in one authorized local transaction, with no intermediate L. | Exact authority, release eligibility, error semantics, and recovery semantics. |
| Two gates | Historical reliance and current commit validation are independent; ambiguity blocks ordinary posting. | Projection semantics, effective-point mapping across systems, and conflict-disposition authority. |
| Trust and receipts | Independently pinned governance and recovery quorums; signed, context-bound acceptance receipts; commit binding to the exact receipt. | Membership, thresholds, custody independence, algorithms, rotation, and compromise procedures. |
| Ordering | Evidence-backed cross-system order; otherwise INDETERMINATE. Checkpoint absence does not prove later execution. | Which sequence, causal, or bounded-time mechanisms the selected profile will trust. |
| Execution profile | Scratch-built implementation; r03 and r04 read-only. | Language, storage profile, network, rail, asset, denomination, and deployment target. |

## Operational interpretation

### Correction

Strict exception-first remains the ordinary path. A confirmed external payment is evidence of an external effect; it does not itself authorize a ledger credit or erase an exception. Any retrospective correction path must be separately versioned, explicitly authorized, and independently qualified.

### Option 1

Where an original payment is independently confirmed and a replacement attempt is independently adjudicated as having no effect, the proposed correction clears the replacement exposure in its own committed scope and period while posting the original credit in the original commitment's scope and period. Both local accounting changes must be atomic. No intermediate L balance is allowed.

### Two independent gates

- **Historical-reliance gate:** Determines whether the proposed correction conflicts with decisions that relied on the historical state. Its result is CLEAR, CONFLICT, or INDETERMINATE.
- **Current-validation gate:** Validates the proposed commit against current caps, scopes, periods, authority, and correction constraints. Its result is PASS, FAIL, or UNAVAILABLE_OR_AMBIGUOUS.

A normal correction may proceed only where the historical gate permits it and the current gate passes. Ambiguity blocks ordinary posting.

### Trust and receipts

A receipt must be bound to the exact checkpoint, verification profile, signer authority, and decision context. Receipt authenticity, signer authority, checkpoint acceptance, acceptance-before-commit ordering, and actual decision use are separate claims.

Governance and recovery authority must be independently anchored. Routine key rotation and compromise recovery are distinct processes.

### Ordering

Cross-system order must be supported by an explicitly selected and qualified evidence profile. If the ordering evidence is missing, incomparable, or ambiguous, the result is INDETERMINATE. Absence from a checkpoint is not proof that an execution happened later.

## Decision lifecycle

Every item must be marked as one of:
- **ACCEPTED-IN-PRINCIPLE** — owner direction recorded, not yet frozen.
- **OPEN** — selection required before the affected implementation can be qualified.
- **FROZEN** — exact version and authority recorded.
- **SUPERSEDED** — replaced by a named later decision.

No entry in this initial register is marked FROZEN.
