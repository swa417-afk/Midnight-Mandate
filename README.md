# Midnight Mandate — PS-0.1

**Maintainer:** Sierra Warren  
**Repository owner:** [swa417-afk](https://github.com/swa417-afk)  
**Implementation status:** Clean-room foundation in progress  
**Release status:** Not qualified for live deployment

PS-0.1 is the next clean-room implementation track for the Midnight Mandate work. It is intended to implement a governed, auditable lifecycle for obligations, portions, execution attempts, evidence-backed decisions, accounting effects, and external settlement reconciliation.

This repository begins with the project contract, policy register, architecture boundaries, and qualification controls. It does not yet contain executable settlement logic. Language, storage profile, network, rail, asset, denomination, and deployment target remain open.

## Authoritative planning baseline

The owner-designated [implementation contract and module plan](https://hyperagent.com/thread/cmxlnxoih0ke107adgbdh4ydr) remain the planning baseline.

This repository does not replace, silently reinterpret, or claim to reproduce that source. The baseline must be reconciled against repository documents before implementation modules are treated as authoritative. Any discrepancy is recorded explicitly.

## Provenance and isolation

- PS-0.1 is a clean-room implementation.
- r03 and r04 are read-only references, not source baselines.
- No implementation code is imported from either reference.
- Protected Midnight Shield repositories are outside this project's scope and must remain untouched.
- Design evidence, simulated behavior, and qualification evidence remain distinct.

## Governing policy posture

- Strict exception-first correction is the default.
- A confirmed external payment does not, by itself, authorize an accounting credit.
- Historical-reliance review and current commit validation are independent gates.
- Ambiguous ordering or evidence blocks ordinary posting.
- Option 1 requires a separately authorized, atomic local accounting transition; no intermediate released balance is permitted.
- Governance, recovery, receipt, and ordering profiles remain open until explicitly selected and versioned.

These are accepted directions in principle, not a frozen production policy. See [the policy decision register](docs/decisions/policy-decision-register.md).

## Repository map

- `docs/baseline/` — authority and traceability to the planning baseline
- `docs/decisions/` — versioned policy and architecture decisions
- `docs/architecture/` — boundaries and invariants, subject to baseline reconciliation
- `docs/operations/` — workspace, qualification, and release boundaries

## Current non-goals

This repository does not authorize live payment execution, production credentials, network integration, rail dispatch, signing-key custody, recovery-key custody, deployment, or production designation. No test or build is authorized until the separate scratch-readiness gate is cleared.

## Sensitive material

Do not commit secrets, private keys, witness material, production credentials, customer data, or private evidence. See `.gitignore` and the workspace controls before adding any data.

## Change discipline

Changes must preserve source provenance and distinguish:
1. accepted requirements,
2. proposed designs,
3. implementation behavior,
4. tested behavior, and
5. independently qualified behavior.

A passing local test is not production qualification.
