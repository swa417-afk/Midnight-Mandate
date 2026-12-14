# ADR-0001: Clean-Room Origin and Reference Boundaries

**Status:** Accepted in principle  
**Date:** 2026-12-14

## Context

PS-0.1 follows earlier Midnight Mandate reference work. Those references contain useful evidence and design learning, but they have different scopes, assumptions, and known limitations. Treating either as an implementation baseline would carry forward unqualified behavior and assumptions.

## Decision

PS-0.1 is a clean-room implementation in a new isolated workspace and repository.

- r03 remains a read-only accounting-semantics reference.
- r04 remains a read-only application/evidence-handling reference.
- No source code, tests, or qualification claims are inherited from either reference.
- Protected Shield repositories remain outside the implementation boundary.
- The owner-designated Hyperagent implementation contract and module plan remain the planning baseline.

## Consequences

The new implementation must establish its own domain contracts, state transitions, persistence semantics, verification evidence, and qualification record. Reference findings may be cited with provenance, but cannot substitute for PS-0.1 evidence.

This decision does not select a programming language, database, network, rail, asset, denomination, or deployment target.
