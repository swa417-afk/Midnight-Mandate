# ADR-0002: Option 1 Atomic Correction Semantics

**Status:** Accepted direction in principle; policy and authority details remain open  
**Date:** 2026-12-14

## Context

An original payment may be independently confirmed after its original release has been consumed or its funds have been re-reserved under a replacement attempt. Crediting from the parent's currently released balance can therefore misattribute or double-use principal.

## Proposed transition

After independent adjudication establishes that the replacement attempt had no external effect, and after all required authorities and validation gates pass:

1. Clear the replacement reservation or dispute exposure in the replacement's own committed scopes and periods.
2. Post one credit for the confirmed original payment in the original commitment's scopes and periods.
3. Apply both local accounting changes in one local transaction.
4. Do not create an intermediate L balance.
5. Preserve the original release and replacement reservation as historical events; do not rewrite their positions or attribution.

The parent-level shorthand may be represented as R→C or D→C, but the underlying scope-specific debits and credits must retain their separate attribution.

## Guardrails

- L denotes current released principal that has not been re-reserved, not cumulative historical releases.
- Do not reopen the original release.
- Do not refund historical A.
- Do not silently net attempts or substitute scopes or periods.
- Confirmed payment or pending credit does not authorize another dispatch.
- If both attempts paid, only one fulfillment credit is allowed; the other effect remains an overpayment/recovery exception.
- External payment effects are not rolled back by the local accounting transaction.

## Open decisions

The following remain OPEN and must be resolved before the affected behavior is frozen or qualified:

- Exact authority to authorize the correction.
- Release eligibility and the evidence required for independent no-effect adjudication.
- Error, crash, and ambiguous-outcome semantics.
- Recovery and reconciliation behavior after a lost response.
- How the transition composes with the two retrospective/current validation gates.
- Exact storage transaction contract.

## Non-claim

This ADR documents intended semantics. It does not establish that any implementation exists or that an external rail can provide exactly-once execution.
