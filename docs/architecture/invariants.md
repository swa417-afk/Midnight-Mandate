# PS-0.1 Cross-Cutting Invariants

**Status:** Design constraints recorded from the current owner direction; subject to exact baseline reconciliation.

## Identity and lifecycle

- Parent obligation, execution portion, and individual attempt are distinct identities.
- A parent-level view must not erase the distinct history or scope attribution of its portions and attempts.
- External effect identity must be stable enough to support independent reconciliation.

## Accounting attribution

- Preserve the original commitment's scopes and periods for its credit.
- Preserve the replacement reservation's scopes and periods for its clearing transition.
- Do not substitute periods or scopes during correction.
- L is current released principal that has not been re-reserved, not historical cumulative release.
- Historical A is not refunded or rewritten by a correction.
- Projected cap usage and external payment exposure are distinct from actual A/C/R/D/O counters.

## Historical and current decision gates

- Historical-reliance evaluation and current commit validation are independent.
- A historical projection is not inserted as a synthetic journal entry.
- The historical effective point is tied to authenticated original payment execution position when that position is supportable.
- If execution, finality, cross-system ordering, period attribution, or model semantics cannot be established, historical reliance is INDETERMINATE.
- CONFLICT requires an explicit, versioned disposition before a retrospective extension can permit ordinary correction.
- Current validation must pass against all affected scopes, periods, caps, authority, and correction constraints.
- An unavailable or ambiguous gate blocks ordinary posting.

## Evidence and ordering

Keep these claims distinct:
- receipt authenticity,
- signer authority at the relevant time,
- checkpoint validity,
- checkpoint acceptance,
- acceptance-before-commit ordering,
- actual decision use,
- historical-reliance result.

A valid signature is not proof that the signer had authority. A valid acceptance receipt is not, by itself, proof that acceptance preceded the actual commit. Checkpoint absence is not proof of later execution. Missing or incomparable ordering evidence is INDETERMINATE.

## Commit and external effects

- A stable decision-intent identity exists before acceptance is bound.
- A successful commit receipt binds the intent and acceptance evidence to the actual journal position and resulting state.
- Lookup by journal-unique intent identity reconstructs the actual successful commit after a lost response.
- A lookup miss is not proof of rollback.
- An ambiguous result remains unresolved; do not repeat a write or external effect merely because an acknowledgement was lost.
- Reconcile external payments by their rail attempt identity before another action.
- Local database atomicity does not imply atomicity with an external payment system.

## Fail-closed rule

When the evidence required for a decision is absent, contradictory, unauthenticated, out of scope, or incomparable, the decision must remain blocked or INDETERMINATE according to the governing policy. Do not silently downgrade the evidence requirement.
