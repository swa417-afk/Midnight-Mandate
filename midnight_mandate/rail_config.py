"""Ticket I03: configured, injectable rail adapter.

Introduces an explicit rail profile and an adapter protocol so the coordinator
no longer hard-wires the fake ledger. Design rules (from the qualification
plan, Appendix B):

* The fake ledger is a TEST DOUBLE. It is only constructed when the profile
  explicitly names the simulator rail.
* Unknown or unsupported rail names fail closed: constructing an app against a
  rail that has no qualified adapter implementation raises RailProfileError.
* The default profile remains the local simulator so existing tests and the
  demo keep working unchanged; that default is explicitly labeled simulated.

No business logic moves in this ticket: adapter behavior, fencing, evidence
and settlement are untouched. This is wiring + configuration only.
"""
from __future__ import annotations

from .adapter import FakeLedgerAdapter

# Well-known rail identifiers. Only the simulator has an implementation in
# this repository; anything else must be supplied by the caller.
SIMULATOR_RAIL = "simulator"

# Capabilities declared per rail id. A rail may not claim a capability its
# adapter does not implement; unknown rails have NO declared capabilities.
KNOWN_RAILS = {
    SIMULATOR_RAIL: {
        "description": "Local SQLite fake ledger (test double). Shared-host "
                       "simulation only; not Midnight, Cardano or any live rail.",
        "simulated": True,
        "retry_mode": "fenced-new-attempt",  # the only mode R04 implements today
    },
}


class RailProfileError(Exception):
    """Raised when a rail profile is unknown, unsupported or inconsistent."""


class RailProfile:
    """Explicit, validated description of the rail an app instance talks to."""

    def __init__(self, rail_id: str = SIMULATOR_RAIL, environment: str = "local-sim"):
        if rail_id not in KNOWN_RAILS:
            raise RailProfileError(
                f"unknown rail {rail_id!r}: no qualified adapter exists; "
                "fail-closed per qualification plan R1/R8. Supply an adapter "
                "implementing RailAdapterProtocol with an audited profile.")
        caps = KNOWN_RAILS[rail_id]
        if not caps["simulated"] and environment == "local-sim":
            raise RailProfileError("non-simulated rail cannot use the local-sim environment")
        self.rail_id = rail_id
        self.environment = environment
        self.simulated = caps["simulated"]
        self.retry_mode = caps["retry_mode"]

    def describe(self) -> dict:
        return {
            "rail_id": self.rail_id,
            "environment": self.environment,
            "simulated": self.simulated,
            "retry_mode": self.retry_mode,
            "note": ("local fake ledger; shared-host simulation only"
                     if self.simulated else "unqualified: no adapter implementation in repo"),
        }


class RailAdapterProtocol:
    """Structural contract every rail adapter must satisfy.

    Documented here (ticket I03) rather than enforced at runtime so the fake
    adapter needs no inheritance; a real adapter is checked by conformance
    tests (T00/T01) before any external use.
    """

    _required = (
        "adapter_id", "adapter_version",   # identity
        "submit", "query", "fence",        # protocol surface used by execution.py
        "bind", "identity",                # pairing / trust anchors
        "fund", "inject_fault", "pending_fault", "mine", "reorg",
        "balances", "transfers", "height", # inspection / demo controls
    )

    @classmethod
    def check_conformance(cls, adapter) -> list:
        missing = [name for name in cls._required
                   if not callable(getattr(adapter, name, None))
                   and not isinstance(getattr(adapter, name, None), str)]
        return missing


def build_adapter(profile: RailProfile, data_dir: str, adapter=None):
    """Resolve the adapter for a profile.

    Order of precedence:
      1. caller-supplied adapter (injection for tests / future rails);
      2. the registered implementation for the profile's rail;
      3. fail closed (RailProfileError).
    A caller-supplied adapter must still match the profile's rail family:
    injecting a fake adapter is only allowed for the simulator rail, so a
    future real-rail profile cannot silently run against the test double.
    """
    if adapter is not None:
        if not profile.simulated and isinstance(adapter, FakeLedgerAdapter):
            raise RailProfileError(
                "refusing to run the fake ledger test double against a "
                f"non-simulated rail profile {profile.rail_id!r}")
        missing = RailAdapterProtocol.check_conformance(adapter)
        if missing:
            raise RailProfileError(f"adapter missing protocol members: {missing}")
        return adapter
    if profile.rail_id == SIMULATOR_RAIL:
        import os
        return FakeLedgerAdapter(os.path.join(data_dir, "adapter.sqlite3"))
    raise RailProfileError(f"no adapter implementation registered for rail {profile.rail_id!r}")
