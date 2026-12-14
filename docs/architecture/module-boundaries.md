# Provisional Module-Boundary Map

**Status:** Reconciliation aid only; not the canonical module plan.

The owner-designated Hyperagent implementation contract and module plan remain authoritative. This map records capability boundaries already present in the PS-0.1 discussions so they can be checked against that source. It must not be used to silently replace the source plan.

## Candidate capability boundaries

| Capability | Responsibility boundary | Key exclusion |
|---|---|---|
| Obligation and portion lifecycle | Parent obligation, execution portion, and attempt identities and their state transitions. | Do not collapse a portion and an attempt into one identity. |
| External execution boundary | Dispatch, attempt identity, rail response, and reconciliation of external effects. | A local database transaction cannot reverse an external payment. |
| Accounting journal and cap state | A/C/R/D/O accounting semantics, scope/period attribution, cap validation, and committed postings. | Do not treat a projection as an actual journal entry. |
| Historical-reliance evaluation | Reconstruct the historical decision context and classify reliance conflicts. | Must not mutate actual journal state. |
| Current commit validation | Validate the proposed transition against current scopes, periods, caps, constraints, and authority. | Must remain independent of historical-reliance evaluation. |
| Governance and recovery | Pinned roots, quorum authority, routine rotation, compromise response, and independent recovery authority. | Compromised governance must not appoint or redefine its own recovery quorum. |
| Evidence and checkpoint receipts | Checkpoint identity, signer authority, verification profile, authenticated acceptance, and context binding. | Receipt signature alone does not prove ordering or actual decision use. |
| Cross-system ordering | Evaluate authenticated causal, sequence, or bounded-time evidence under a selected trust profile. | Missing or ambiguous evidence returns INDETERMINATE. |
| Commit-intent and outcome binding | Bind pre-commit intent and accepted evidence to the actual successful journal commit. | A lost response is not evidence of rollback or permission to repeat a write. |

## Dependency direction to validate

The following dependency direction is a working constraint, not a finalized package graph:

1. Domain identities and transition rules define the vocabulary.
2. Governance and evidence verification establish which claims and actors can be trusted.
3. Ordering evaluation consumes verified claims and the selected ordering profile.
4. Historical-reliance evaluation reads an actual journal history and emits a separate projection/result.
5. Current validation evaluates the proposed transition against current state and policy.
6. The posting boundary commits only an authorized transition and binds the result to a durable intent.
7. External execution and reconciliation remain explicit boundaries with independent effect identities.

Core domain decisions should not depend on transport, user interface, or a specific database API. The eventual package layout must follow the reconciled contract and selected implementation language.

## Required reconciliation

Before creating executable modules, compare each capability and dependency above with the canonical Hyperagent plan. Record retained, renamed, split, merged, omitted, or newly introduced boundaries. Resolve conflicts explicitly.
