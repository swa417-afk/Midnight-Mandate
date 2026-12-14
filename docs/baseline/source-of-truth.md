# Planning Baseline and Source Authority

**Status:** Owner-designated baseline; exact source import and reconciliation pending.

## Canonical planning source

The project owner designated the following resource as the implementation contract and module-plan baseline:

https://hyperagent.com/thread/cmxlnxoih0ke107adgbdh4ydr

That source remains authoritative for implementation planning unless the owner explicitly supersedes it.

## Repository rule

Documents in this repository are implementation records and traceability aids. They must not silently replace, rewrite, or outrank the owner-designated baseline.

Before implementation modules are frozen:

1. Retrieve the exact baseline content from its authoritative source.
2. Record its title, revision or timestamp, and a content digest where available.
3. Reconcile each repository requirement and module boundary against that source.
4. Record conflicts, omissions, and additions as explicit decisions.
5. Obtain an owner decision for any material divergence.

## Current evidence limitation

The exact Hyperagent content has not been imported into this repository in this initial commit. This file records the authority link and the required reconciliation procedure; it is not a copy of the implementation contract.

No claim is made that the repository's provisional module map is identical to the linked plan.

## Reference-source boundaries

- r03 may inform accounting semantics and known reconstruction limitations.
- r04 may inform application/evidence-handling patterns and known limitations.
- Neither is a PS-0.1 implementation baseline.
- Their code, tests, and reported results do not qualify PS-0.1.
- Protected Shield repositories are not sources for this implementation and are outside scope.
