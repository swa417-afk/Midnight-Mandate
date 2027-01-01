"""Application facade: the lifecycle a developer (or the web UI) drives.

  create_mandate -> propose_service -> authorize -> execute -> reconcile ->
  settle, plus cancel / dispute / revoke and the fault-injection controls.
Everything goes through engine.py / execution.py; this file holds no business
rules of its own beyond naming and wiring.
"""
from __future__ import annotations

import json
import os

from . import engine, execution, reconcile, store
from .adapter import FakeLedgerAdapter
from .clock import PersistentClock
from .engine import Rejected
from .rail_config import SIMULATOR_RAIL, RailProfile, RailProfileError, build_adapter

DEFAULT_ASSET = "SIMUSD"


class MandateApp:
    def __init__(self, data_dir: str, clock_start: int = 20, *, adapter=None,
                 rail: RailProfile | None = None, rail_id: str = SIMULATOR_RAIL,
                 environment: str = "local-sim"):
        os.makedirs(data_dir, exist_ok=True)
        self.data_dir = data_dir
        # Ticket I03: the rail is an explicit, validated profile; the fake
        # ledger is only built for the simulator profile (the default).
        self.rail_profile = rail if rail is not None else RailProfile(
            rail_id=rail_id, environment=environment)
        self.adapter = build_adapter(self.rail_profile, data_dir, adapter=adapter)
        self.conn = store.connect(os.path.join(data_dir, "mandate.sqlite3"))
        store.init_schema(self.conn)
        self.clock = PersistentClock(self.conn, clock_start)
        from .evidence import bind
        bind(self.conn, self.adapter, self.rail_profile)

    def close(self):
        self.conn.close()

    # ---- setup -------------------------------------------------------------
    def create_mandate(self, *, owner: str, agent: str, asset: str = DEFAULT_ASSET,
                       max_tx: int = 100, cap_owner: int = 100, cap_policy: int = 100,
                       cap_delegation: int = 100, ttl: int = 1000, fund_owner: int = 100) -> dict:
        now = self.clock.now()
        pol = engine.next_id(self.conn, "pol")
        d_id = engine.next_id(self.conn, "mandate")
        engine.register_policy(self.conn, now=now, policy_commit=pol, owner_ns=owner, asset=asset,
                               max_tx_value=max_tx, command={"cmd": "policy", "id": pol})
        for st, sid, cap in (("owner", owner, cap_owner), ("policy", pol, cap_policy),
                             ("delegation", d_id, cap_delegation)):
            engine.set_scope_cap(self.conn, now=now, scope_type=st, scope_id=sid, asset=asset, cap=cap,
                                 command={"cmd": "cap", "st": st, "id": sid, "cap": cap})
        engine.issue_mandate(self.conn, now=now, d_id=d_id, owner_ns=owner, agent_commit="agent:" + agent,
                             policy_commit=pol, not_before=0, expires_at=now + ttl, period_anchor=0,
                             period_duration=1_000_000_000, command={"cmd": "mandate", "id": d_id})
        if fund_owner:
            self.adapter.fund(owner, asset, fund_owner)
        return {"d_id": d_id, "policy": pol, "owner": owner}

    def propose_service(self, *, d_id: str, provider: str, price: int, service_in: int = 15,
                        payment_in: int = 25, asset: str = DEFAULT_ASSET) -> dict:
        now = self.clock.now()
        owner = self.conn.execute("SELECT owner_ns FROM mandates WHERE d_id=?", (d_id,)).fetchone()
        if owner is None:
            raise Rejected("UNKNOWN_MANDATE", d_id)
        cid = engine.next_id(self.conn, "svc")
        terms = "terms:" + cid
        engine.propose_commitment(self.conn, now=now, commitment_id=cid, terms_digest=terms,
                                  payer=owner[0], provider=provider, price=price, asset=asset,
                                  service_deadline=now + service_in, payment_deadline=now + payment_in,
                                  command={"cmd": "propose", "cid": cid})
        engine.accept_commitment(self.conn, now=now, commitment_id=cid, terms_digest=terms,
                                 command={"cmd": "accept", "cid": cid})
        return {"commitment_id": cid}

    # ---- lifecycle ---------------------------------------------------------
    def authorize(self, *, d_id: str, commitment_id: str) -> dict:
        now = self.clock.now()
        c = self.conn.execute("SELECT price, asset FROM commitments WHERE commitment_id=?",
                              (commitment_id,)).fetchone()
        if c is None:
            raise Rejected("UNKNOWN_COMMITMENT", commitment_id)
        op_id = engine.next_id(self.conn, "op")
        owner, policy, deleg = engine.scope_refs_for_mandate(self.conn, now, d_id, c[1])
        engine.authorize_intent(
            self.conn, now=now, op_id=op_id, nonce="nonce-" + op_id, commitment_id=commitment_id,
            d_id=d_id, amount=c[0], asset=c[1], owner_scope=owner, policy_scope=policy,
            delegation_scope=deleg, command={"cmd": "authorize", "op_id": op_id, "cid": commitment_id})
        return {"op_id": op_id}

    def execute(self, *, op_id: str, crash=None) -> dict:
        now = self.clock.now()
        profile = self.rail_profile.describe()
        prep = execution.prepare_execution(self.conn, now=now, op_id=op_id,
                                           command={"cmd": "prepare", "op_id": op_id,
                                                    "n": self._attempts(op_id) + 1},
                                           rail_binding={"rail_id": profile["rail_id"],
                                                         "environment": profile["environment"]})
        return execution.dispatch_execution(self.conn, self.adapter, now=now,
                                            attempt_id=prep["attempt_id"], crash=crash)

    def _attempts(self, op_id):
        return self.conn.execute("SELECT COUNT(*) FROM executions WHERE op_id=?", (op_id,)).fetchone()[0]

    def latest_attempt(self, op_id):
        r = self.conn.execute("SELECT attempt_id FROM executions WHERE op_id=? ORDER BY attempt_no DESC LIMIT 1",
                              (op_id,)).fetchone()
        if r is None:
            raise Rejected("NO_ATTEMPT", op_id)
        return r[0]

    def reconcile(self, *, op_id: str) -> dict:
        return execution.reconcile_attempt(self.conn, self.adapter, now=self.clock.now(),
                                           attempt_id=self.latest_attempt(op_id))

    def recover(self, *, escalation_owner: str) -> dict:
        """Manually run local-simulator recovery; owner is an escalation record, not a notification."""
        from .recovery import recover_outstanding
        return recover_outstanding(self.conn, self.adapter, now=self.clock.now(),
                                   escalation_owner=escalation_owner)

    def resolve_no_effect(self, *, op_id: str) -> dict:
        return execution.resolve_no_effect(self.conn, self.adapter, now=self.clock.now(),
                                           attempt_id=self.latest_attempt(op_id))

    def settle(self, *, op_id: str) -> dict:
        aid = self.latest_attempt(op_id)
        return execution.settle_from_attempt(self.conn, now=self.clock.now(), attempt_id=aid,
                                             command={"cmd": "settle", "op_id": op_id, "attempt": aid})

    def cancel(self, *, op_id: str) -> dict:
        asset = self.conn.execute("SELECT asset FROM reservations WHERE op_id=?", (op_id,)).fetchone()
        if asset is None:
            raise Rejected("UNKNOWN_OP", op_id)
        return engine.cancel_intent(self.conn, now=self.clock.now(), op_id=op_id, asset=asset[0],
                                    command={"cmd": "cancel", "op_id": op_id})

    def expire(self, *, op_id: str) -> dict:
        r = self.conn.execute("SELECT r.asset, c.payment_deadline FROM reservations r JOIN commitments c "
                              "ON c.commitment_id=r.commitment_id WHERE r.op_id=?", (op_id,)).fetchone()
        if r is None:
            raise Rejected("UNKNOWN_OP", op_id)
        now = self.clock.now()
        return engine.expire_overdue(self.conn, now=now, op_id=op_id, asset=r[0], deadline=r[1],
                                     command={"cmd": "expire", "op_id": op_id, "t": now})

    def revoke(self, *, d_id: str) -> dict:
        return engine.revoke_mandate(self.conn, now=self.clock.now(), d_id=d_id,
                                     command={"cmd": "revoke", "d_id": d_id})

    # ---- environment controls ---------------------------------------------
    def advance_clock(self, *, seconds: int) -> dict:
        return {"now": self.clock.advance(int(seconds))}

    def mine(self, *, blocks: int = 1) -> dict:
        return {"height": self.adapter.mine(int(blocks))}

    def inject_fault(self, *, name) -> dict:
        self.adapter.inject_fault(name or None)
        return {"fault": name or None}

    # ---- inspection --------------------------------------------------------
    def state(self) -> dict:
        q = lambda sql, *a: self.conn.execute(sql, a).fetchall()
        scopes = [dict(zip(("scope_type", "scope_id", "asset", "period", "cap", "A", "C", "R", "D"), r))
                  for r in q("SELECT scope_type, scope_id, asset, period, cap, a_val, c_val, r_val, d_val "
                             "FROM accounting ORDER BY scope_type, scope_id, period")]
        for s in scopes:
            s["O"] = s["R"] + s["D"]
        journal = [dict(zip(("seq", "type", "digest", "prev", "ts", "payload"), (r[0], r[1], r[2], r[3], r[4],
                                                                            json.loads(r[5]))))
                   for r in q("SELECT seq, event_type, event_digest, prev_digest, ts, payload_json "
                              "FROM journal ORDER BY seq")]
        return {
            "now": self.clock.now(), "chain_height": self.adapter.height(),
            "pending_fault": self.adapter.pending_fault(),
            "mandates": [dict(zip(("d_id", "owner", "policy", "expires_at", "revoked"), r))
                         for r in q("SELECT d_id, owner_ns, policy_commit, expires_at, revoked FROM mandates")],
            "scopes": scopes,
            "commitments": [dict(zip(("id", "payer", "provider", "price", "asset", "state", "service_deadline",
                                      "payment_deadline"), r))
                            for r in q("SELECT commitment_id, payer, provider, price, asset, state, "
                                       "service_deadline, payment_deadline FROM commitments")],
            "reservations": [dict(zip(("op_id", "commitment", "d_id", "amount", "status"), r))
                             for r in q("SELECT op_id, commitment_id, d_id, amount, status FROM reservations")],
            "executions": [dict(zip(("attempt_id", "op_id", "status", "key", "locator"), r))
                           for r in q("SELECT attempt_id, op_id, status, idempotency_key, external_ref "
                                      "FROM executions ORDER BY op_id, attempt_no")],
            "postings": [dict(zip(("op_id", "locator", "debit", "credit", "amount", "grade"), r))
                         for r in q("SELECT op_id, locator, debit_account, credit_account, amount, grade "
                                    "FROM financial_postings")],
            "adapter": {"balances": self.adapter.balances(), "transfers": self.adapter.transfers()},
            "journal": journal,
            "verification": reconcile.full_report(self.conn, self.adapter),
            "rail_profile": self.rail_profile.describe(),
        }
