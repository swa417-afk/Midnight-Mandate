"""Core R02 transition engine.

Implements a slice of MM-JOURNAL/0.2-draft section 5 (commitment and
authorization state machines) and section 4 (accounting domains), against
the SQLite schema in store.py.

Scope of this slice (stated plainly, not glossed over):

  IMPLEMENTED: commitment propose/accept, authorize (A/R/O), report,
  dispute (section 4 "dispute" transition, R-a/D+a, O unchanged), settle
  from reserved/reported/disputed, cancel from reserved/reported/disputed,
  deadline-triggered expiry-to-dispute, command-digest dedup (MM-VS-09),
  checked-integer / reject-before-arithmetic guards (MM-VS-10), and a
  hash-chained journal entry per committed transition.

  Execution/dispatch/adapter reconciliation lives in execution.py
  and adapter.py; independent verification in reconcile.py; the app facade
  in app.py.

  NOT YET IMPLEMENTED in this slice: case lifecycle (5.4),
  CHECKPOINT_RECORDED, financial-journal double-entry postings beyond a
  single settle-time row, and the independent reconciliation engine that
  rebuilds accounting purely from journal history (section 3's strongest
  requirement). Those are the next slice, not claimed as done here.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass

from . import store
from .canonical import command_digest as _command_digest
from .canonical import event_digest as _event_digest


from .errors import Rejected


@dataclass(frozen=True)
class ScopeRef:
    scope_type: str  # 'owner' | 'policy' | 'delegation'
    scope_id: str
    period: int


def period_index(now: int, anchor: int, duration: int) -> int:
    if duration <= 0:
        raise ValueError("duration must be positive")
    if now < anchor:
        raise Rejected("TIME_BEFORE_ANCHOR", f"now={now} < anchor={anchor}")
    return (now - anchor) // duration


def register_scope_period(conn, scope_type: str, scope_id: str, asset: str,
                           period: int, cap: int) -> None:
    conn.execute(
        """INSERT OR IGNORE INTO accounting
           (scope_type, scope_id, asset, period, cap)
           VALUES (?, ?, ?, ?, ?)""",
        (scope_type, scope_id, asset, period, cap),
    )


def _get_or_dedupe(conn, command: dict):
    """Returns (digest, cached_result_or_None)."""
    digest = _command_digest(command)
    row = conn.execute(
        "SELECT result_json FROM commands WHERE command_digest = ?", (digest,)
    ).fetchone()
    if row is not None:
        return digest, json.loads(row[0])
    return digest, None


def _store_command_result(conn, digest: str, now: int, result: dict) -> None:
    conn.execute(
        "INSERT INTO commands (command_digest, result_json, created_at) VALUES (?,?,?)",
        (digest, json.dumps(result, sort_keys=True), now),
    )


def _append_journal(conn, now: int, event_type: str, payload: dict, command_digest: str) -> str:
    seq = store.next_seq(conn)
    prev = store.last_journal_digest(conn)
    event = {
        "seq": str(seq),
        "prev_digest": prev,
        "event_type": event_type,
        "payload": payload,
        "command_digest": command_digest,
        "ts": str(now),
    }
    digest = _event_digest(event)
    conn.execute(
        """INSERT INTO journal (seq, prev_digest, event_digest, event_type, payload_json, command_digest, ts)
           VALUES (?,?,?,?,?,?,?)""",
        (seq, prev, digest, event_type, json.dumps(payload, sort_keys=True), command_digest, now),
    )
    return digest


def require_unfrozen(conn, op_id):
    # Must be called while holding the same write transaction as the action.
    if not conn.in_transaction:
        raise RuntimeError("freeze checks require a transaction")
    if conn.execute("SELECT 1 FROM recovery_freezes WHERE op_id=?", (op_id,)).fetchone():
        raise Rejected("RECOVERY_FROZEN", op_id)


def _tx(conn):
    conn.execute("BEGIN IMMEDIATE")


# --------------------------------------------------------------------------
# Commitment lifecycle (section 5.1, rows 1-2)
# --------------------------------------------------------------------------

def propose_commitment(conn, *, now: int, commitment_id: str, terms_digest: str,
                        payer: str, provider: str, price: int, asset: str,
                        service_deadline: int, payment_deadline: int,
                        command: dict) -> dict:
    if price <= 0:
        raise Rejected("INVALID_AMOUNT", "price must be positive")
    digest, cached = _get_or_dedupe(conn, command)
    if cached is not None:
        return cached
    _tx(conn)
    try:
        conn.execute(
            """INSERT INTO commitments
               (commitment_id, terms_digest, payer, provider, price, asset,
                service_deadline, payment_deadline, state, version)
               VALUES (?,?,?,?,?,?,?,?, 'PROPOSED', 0)""",
            (commitment_id, terms_digest, payer, provider, price, asset,
             service_deadline, payment_deadline),
        )
        jd = _append_journal(conn, now, "COMMITMENT_PROPOSED",
                              {"commitment_id": commitment_id, "terms_digest": terms_digest},
                              digest)
        result = {"ok": True, "commitment_id": commitment_id, "event_digest": jd}
        _store_command_result(conn, digest, now, result)
        conn.execute("COMMIT")
        return result
    except Exception:
        conn.execute("ROLLBACK")
        raise


def accept_commitment(conn, *, now: int, commitment_id: str, terms_digest: str,
                       command: dict) -> dict:
    digest, cached = _get_or_dedupe(conn, command)
    if cached is not None:
        return cached
    _tx(conn)
    try:
        row = conn.execute(
            "SELECT state, terms_digest, version FROM commitments WHERE commitment_id=?",
            (commitment_id,),
        ).fetchone()
        if row is None:
            raise Rejected("NOT_FOUND", commitment_id)
        state, stored_digest, version = row
        if state != "PROPOSED":
            raise Rejected("BAD_STATE", f"commitment is {state}")
        if stored_digest != terms_digest:
            raise Rejected("TERMS_MISMATCH")
        conn.execute(
            "UPDATE commitments SET state='ACCEPTED', version=? WHERE commitment_id=?",
            (version + 1, commitment_id),
        )
        jd = _append_journal(conn, now, "COMMITMENT_ACCEPTED",
                              {"commitment_id": commitment_id}, digest)
        result = {"ok": True, "commitment_id": commitment_id, "event_digest": jd}
        _store_command_result(conn, digest, now, result)
        conn.execute("COMMIT")
        return result
    except Exception:
        conn.execute("ROLLBACK")
        raise


# --------------------------------------------------------------------------
# Authorization / accounting (section 4 + 5.1 row 3 + 5.2 row 1)
# --------------------------------------------------------------------------

def authorize_intent(conn, *, now: int, op_id: str, nonce: str, commitment_id: str,
                      d_id: str, amount: int, asset: str,
                      owner_scope: ScopeRef, policy_scope: ScopeRef,
                      delegation_scope: ScopeRef, command: dict) -> dict:
    # Guards checked BEFORE any arithmetic (F-equivalent of MM-VS-10).
    if amount <= 0:
        raise Rejected("INVALID_AMOUNT", "amount must be positive")
    digest, cached = _get_or_dedupe(conn, command)
    if cached is not None:
        return cached

    _tx(conn)
    try:
        mrow = conn.execute(
            "SELECT owner_ns, policy_commit, expires_at, not_before, revoked FROM mandates WHERE d_id=?",
            (d_id,),
        ).fetchone()
        if mrow is None:
            raise Rejected("UNKNOWN_MANDATE", d_id)
        owner_ns, policy_commit, expires_at, not_before, revoked = mrow
        if revoked:
            raise Rejected("REVOKED")
        if not (not_before <= now < expires_at):
            raise Rejected("EXPIRED_OR_NOT_YET_VALID")

        prow = conn.execute(
            "SELECT max_tx_value, active FROM policies WHERE policy_commit=?",
            (policy_commit,),
        ).fetchone()
        if prow is None:
            raise Rejected("UNKNOWN_POLICY")
        max_tx_value, active = prow
        if not active:
            raise Rejected("POLICY_INACTIVE")
        if amount > max_tx_value:
            raise Rejected("OVER_MAX_TX_VALUE")

        crow = conn.execute(
            "SELECT state, price, version FROM commitments WHERE commitment_id=?",
            (commitment_id,),
        ).fetchone()
        if crow is None:
            raise Rejected("UNKNOWN_COMMITMENT")
        c_state, price, c_version = crow
        if c_state != "ACCEPTED":
            raise Rejected("COMMITMENT_NOT_ACCEPTED", c_state)
        if amount != price:
            raise Rejected("AMOUNT_MISMATCH", f"amount={amount} price={price}")

        scopes = [
            ("owner", owner_scope),
            ("policy", policy_scope),
            ("delegation", delegation_scope),
        ]
        loaded = {}
        for label, ref in scopes:
            arow = conn.execute(
                """SELECT cap, a_val, c_val, r_val, d_val, version FROM accounting
                   WHERE scope_type=? AND scope_id=? AND asset=? AND period=?""",
                (ref.scope_type, ref.scope_id, asset, ref.period),
            ).fetchone()
            if arow is None:
                raise Rejected("UNKNOWN_SCOPE_PERIOD", f"{label}:{ref.scope_id}:{ref.period}")
            cap, a_val, c_val, r_val, d_val, version = arow
            if c_val + r_val + d_val + amount > cap:
                raise Rejected("OVER_BUDGET", f"{label} scope {ref.scope_id} period {ref.period}")
            # Gross authorization A never refunds (cancel releases R, not A), so it is
            # capped independently of live exposure: A + amount <= L_A.
            if a_val + amount > cap:
                raise Rejected("OVER_AUTHORIZATION",
                               f"{label} scope {ref.scope_id} period {ref.period}: A={a_val}+{amount} > {cap}")
            loaded[label] = (ref, cap, a_val, c_val, r_val, d_val, version)

        # All guards passed for every scope -- apply (+a,0,+a,0,+a) atomically.
        for label, (ref, cap, a_val, c_val, r_val, d_val, version) in loaded.items():
            conn.execute(
                """UPDATE accounting SET a_val=?, r_val=?, version=?
                   WHERE scope_type=? AND scope_id=? AND asset=? AND period=?
                   AND version=?""",
                (a_val + amount, r_val + amount, version + 1,
                 ref.scope_type, ref.scope_id, asset, ref.period, version),
            )
            if conn.execute("SELECT changes()").fetchone()[0] != 1:
                raise Rejected("STALE_SCOPE_VERSION", label)

        try:
            conn.execute(
                """INSERT INTO reservations
                   (op_id, commitment_id, d_id, amount, asset, owner_scope,
                    policy_scope, delegation_scope, period, status, nonce, version)
                   VALUES (?,?,?,?,?,?,?,?,?, 'AuthorizedReserved', ?, 0)""",
                (op_id, commitment_id, d_id, amount, asset,
                 owner_scope.scope_id, policy_scope.scope_id, delegation_scope.scope_id,
                 owner_scope.period, nonce),
            )
        except sqlite3.IntegrityError as e:
            raise Rejected("NONCE_OR_OPID_REUSED", str(e))

        conn.execute(
            "UPDATE commitments SET state='RESERVED', version=? WHERE commitment_id=?",
            (c_version + 1, commitment_id),
        )

        jd = _append_journal(conn, now, "INTENT_AUTHORIZED",
                              {"op_id": op_id, "amount": amount, "asset": asset,
                               "d_id": d_id, "commitment_id": commitment_id},
                              digest)
        result = {"ok": True, "op_id": op_id, "event_digest": jd}
        _store_command_result(conn, digest, now, result)
        conn.execute("COMMIT")
        return result
    except Rejected:
        conn.execute("ROLLBACK")
        raise
    except Exception:
        conn.execute("ROLLBACK")
        raise


def _scope_refs_for_op(conn, op_id: str, asset: str):
    row = conn.execute(
        """SELECT owner_scope, policy_scope, delegation_scope, period, amount, status, version
           FROM reservations WHERE op_id=?""",
        (op_id,),
    ).fetchone()
    if row is None:
        raise Rejected("UNKNOWN_OP", op_id)
    owner_id, policy_id, deleg_id, period, amount, status, version = row
    refs = [
        ScopeRef("owner", owner_id, period),
        ScopeRef("policy", policy_id, period),
        ScopeRef("delegation", deleg_id, period),
    ]
    return refs, amount, status, version


def dispute_intent(conn, *, now: int, op_id: str, asset: str, reason: str, command: dict) -> dict:
    digest, cached = _get_or_dedupe(conn, command)
    if cached is not None:
        return cached
    _tx(conn)
    try:
        refs, amount, status, version = _scope_refs_for_op(conn, op_id, asset)
        if status not in ("AuthorizedReserved", "SettlementReported"):
            raise Rejected("BAD_STATE", status)
        # delta: (0,0,-a,+a,0) -- O unchanged by construction.
        for ref in refs:
            conn.execute(
                """UPDATE accounting SET r_val = r_val - ?, d_val = d_val + ?, version = version + 1
                   WHERE scope_type=? AND scope_id=? AND asset=? AND period=?""",
                (amount, amount, ref.scope_type, ref.scope_id, asset, ref.period),
            )
        conn.execute(
            "UPDATE reservations SET status='Disputed', version=? WHERE op_id=?",
            (version + 1, op_id),
        )
        jd = _append_journal(conn, now, "INTENT_DISPUTED", {"op_id": op_id, "reason": reason}, digest)
        result = {"ok": True, "op_id": op_id, "event_digest": jd}
        _store_command_result(conn, digest, now, result)
        conn.execute("COMMIT")
        return result
    except Rejected:
        conn.execute("ROLLBACK")
        raise


def locator_key(loc: dict) -> str:
    """Canonical native-effect key. Adapter identity is deliberately NOT part of it."""
    return f"{loc['chain_instance']}:{loc['transaction_id']}:{loc['output_index']}"


def _require_final_receipt(conn, op_id: str, amount: int, asset: str, locator: str) -> dict:
    from .evidence import bound_policy, verify_observation

    row = conn.execute(
        "SELECT receipt_json, attempt_id FROM executions WHERE op_id=? AND status='OBSERVED_FINAL' "
        "ORDER BY attempt_no DESC LIMIT 1", (op_id,)).fetchone()
    if row is None or not row[0]:
        raise Rejected("NOT_FINAL", "no final receipt recorded for this operation")
    rc = json.loads(row[0])
    policy = bound_policy(conn)
    who = conn.execute(
        "SELECT c.payer, c.provider FROM reservations r JOIN commitments c "
        "ON c.commitment_id = r.commitment_id WHERE r.op_id=?", (op_id,)).fetchone()
    payer, provider = who
    if rc.get("finality_status") != policy["final_status"]:
        raise Rejected("NOT_FINAL", str(rc.get("finality_status")))
    if rc.get("op_ref") != op_id:
        raise Rejected("BINDING_MISMATCH", "receipt is for another operation")
    if rc["locator"]["chain_instance"] != policy["chain_instance"]:
        raise Rejected("CHAIN_MISMATCH", rc["locator"]["chain_instance"])
    if rc["principal"] != amount:
        raise Rejected("PRINCIPAL_MISMATCH", f"receipt={rc['principal']} authorized={amount}")
    if rc["asset"] != asset:
        raise Rejected("ASSET_MISMATCH", rc["asset"])
    if rc["to"] != provider:
        raise Rejected("RECIPIENT_MISMATCH", rc["to"])
    if rc["from"] != payer:
        raise Rejected("PAYER_MISMATCH", rc["from"])
    if locator_key(rc["locator"]) != locator:
        raise Rejected("LOCATOR_MISMATCH", f"given={locator}")
    if conn.execute("SELECT 1 FROM financial_postings WHERE locator=?",(locator,)).fetchone():
        raise Rejected("LOCATOR_REUSED",locator)
    return verify_observation(conn, row[1], "OBSERVED_FINAL", rc)



def settle_intent(conn, *, now: int, op_id: str, asset: str, locator: str,
                   payer_account: str, provider_account: str, command: dict) -> dict:
    digest, cached = _get_or_dedupe(conn, command)
    if cached is not None:
        return cached
    _tx(conn)
    try:
        require_unfrozen(conn, op_id)
        refs, amount, status, version = _scope_refs_for_op(conn, op_id, asset)
        if status not in ("AuthorizedReserved", "SettlementReported", "Disputed"):
            raise Rejected("BAD_STATE", status)
        # C may only increase against a qualified final receipt (C <= X). No caller,
        # including direct engine callers, can skip this.
        evidence_decision = _require_final_receipt(conn, op_id, amount, asset, locator)
        if status == "Disputed":
            # (0,+a,0,-a,-a)
            for ref in refs:
                conn.execute(
                    """UPDATE accounting SET c_val = c_val + ?, d_val = d_val - ?, version = version + 1
                       WHERE scope_type=? AND scope_id=? AND asset=? AND period=?""",
                    (amount, amount, ref.scope_type, ref.scope_id, asset, ref.period),
                )
        else:
            # (0,+a,-a,0,-a)
            for ref in refs:
                conn.execute(
                    """UPDATE accounting SET c_val = c_val + ?, r_val = r_val - ?, version = version + 1
                       WHERE scope_type=? AND scope_id=? AND asset=? AND period=?""",
                    (amount, amount, ref.scope_type, ref.scope_id, asset, ref.period),
                )
        try:
            conn.execute(
                """INSERT INTO financial_postings
                   (op_id, locator, debit_account, credit_account, amount, asset, grade)
                   VALUES (?,?,?,?,?,?, 'CORROBORATED')""",
                (op_id, locator, payer_account, provider_account, amount, asset),
            )
        except sqlite3.IntegrityError:
            raise Rejected("LOCATOR_REUSED", locator)
        conn.execute(
            "UPDATE reservations SET status='ResolvedSettled', version=? WHERE op_id=?",
            (version + 1, op_id),
        )
        jd = _append_journal(conn, now, "SETTLEMENT_ACCEPTED",
                              {"op_id": op_id, "locator": locator, "amount": amount,
                               "evidence_decision": evidence_decision}, digest)
        result = {"ok": True, "op_id": op_id, "event_digest": jd}
        _store_command_result(conn, digest, now, result)
        conn.execute("COMMIT")
        return result
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def cancel_intent(conn, *, now: int, op_id: str, asset: str, command: dict) -> dict:
    digest, cached = _get_or_dedupe(conn, command)
    if cached is not None:
        return cached
    _tx(conn)
    try:
        require_unfrozen(conn, op_id)
        refs, amount, status, version = _scope_refs_for_op(conn, op_id, asset)
        if status not in ("AuthorizedReserved", "SettlementReported", "Disputed"):
            raise Rejected("BAD_STATE", status)
        # Unknown is not no-effect: any attempt that was dispatched and not
        # proven void may have produced an effect, so cancellation is refused.
        blocking = conn.execute(
            "SELECT COUNT(*) FROM executions WHERE op_id=? "
            "AND status NOT IN ('PREPARED','CANCELLED','FAILED_NO_EFFECT')", (op_id,)
        ).fetchone()[0]
        if blocking:
            raise Rejected("POSSIBLE_EFFECT", f"{blocking} attempt(s) not proven void")
        from .evidence import verify_void_attempts
        verify_void_attempts(conn,op_id)
        conn.execute("UPDATE executions SET status='CANCELLED' WHERE op_id=? AND status='PREPARED'", (op_id,))
        if status == "Disputed":
            for ref in refs:  # (0,0,0,-a,-a)
                conn.execute(
                    """UPDATE accounting SET d_val = d_val - ?, version = version + 1
                       WHERE scope_type=? AND scope_id=? AND asset=? AND period=?""",
                    (amount, ref.scope_type, ref.scope_id, asset, ref.period),
                )
        else:
            for ref in refs:  # (0,0,-a,0,-a)
                conn.execute(
                    """UPDATE accounting SET r_val = r_val - ?, version = version + 1
                       WHERE scope_type=? AND scope_id=? AND asset=? AND period=?""",
                    (amount, ref.scope_type, ref.scope_id, asset, ref.period),
                )
        conn.execute(
            "UPDATE reservations SET status='ResolvedCancelled', version=? WHERE op_id=?",
            (version + 1, op_id),
        )
        jd = _append_journal(conn, now, "CANCELLATION_ACCEPTED", {"op_id": op_id}, digest)
        result = {"ok": True, "op_id": op_id, "event_digest": jd}
        _store_command_result(conn, digest, now, result)
        conn.execute("COMMIT")
        return result
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def expire_overdue(conn, *, now: int, op_id: str, asset: str, deadline: int, command: dict) -> dict:
    """Permissionless expiry: trusted clock only, never caller-supplied (fixes F23)."""
    if now < deadline:
        raise Rejected("NOT_YET_EXPIRED")
    return dispute_intent(conn, now=now, op_id=op_id, asset=asset,
                           reason="deadline_expired", command=command)


def accounting_snapshot(conn, scope_type: str, scope_id: str, asset: str, period: int):
    row = conn.execute(
        """SELECT cap, a_val, c_val, r_val, d_val FROM accounting
           WHERE scope_type=? AND scope_id=? AND asset=? AND period=?""",
        (scope_type, scope_id, asset, period),
    ).fetchone()
    if row is None:
        return None
    cap, a, c, r, d = row
    return {"cap": cap, "A": a, "C": c, "R": r, "D": d, "O": r + d}


# --------------------------------------------------------------------------
# Command runner + setup commands (policy, mandate, caps)
# --------------------------------------------------------------------------

def run_command(conn, now: int, command: dict, event_type: str, body):
    """Run `body()` inside one BEGIN IMMEDIATE transaction with command-digest
    dedup checked INSIDE the transaction. body returns (payload, extra_result).
    Exactly one journal row is appended in the same transaction."""
    digest = _command_digest(command)
    _tx(conn)
    try:
        row = conn.execute(
            "SELECT result_json FROM commands WHERE command_digest = ?", (digest,)
        ).fetchone()
        if row is not None:
            conn.execute("ROLLBACK")
            return json.loads(row[0])
        payload, extra = body()
        jd = _append_journal(conn, now, event_type, payload, digest)
        result = {"ok": True, "event_digest": jd, **(extra or {})}
        _store_command_result(conn, digest, now, result)
        conn.execute("COMMIT")
        return result
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def next_id(conn, prefix: str) -> str:
    _tx(conn)
    try:
        conn.execute("INSERT INTO counters(name, n) VALUES (?, 1) "
                     "ON CONFLICT(name) DO UPDATE SET n = n + 1", (prefix,))
        n = conn.execute("SELECT n FROM counters WHERE name=?", (prefix,)).fetchone()[0]
        conn.execute("COMMIT")
        return f"{prefix}-{n}"
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def register_policy(conn, *, now: int, policy_commit: str, owner_ns: str, asset: str,
                    max_tx_value: int, command: dict) -> dict:
    if max_tx_value < 0:
        raise Rejected("INVALID_AMOUNT")

    def body():
        try:
            conn.execute("INSERT INTO policies (policy_commit, owner_ns, asset, max_tx_value, active) "
                         "VALUES (?,?,?,?,1)", (policy_commit, owner_ns, asset, max_tx_value))
        except sqlite3.IntegrityError as e:
            raise Rejected("POLICY_EXISTS", str(e))
        return {"policy_commit": policy_commit, "owner_ns": owner_ns, "asset": asset,
                "max_tx_value": max_tx_value}, {"policy_commit": policy_commit}
    return run_command(conn, now, command, "POLICY_REGISTERED", body)


def set_scope_cap(conn, *, now: int, scope_type: str, scope_id: str, asset: str,
                  cap: int, command: dict) -> dict:
    """Create a scope cap, or raise/keep it. A cap may not drop below usage
    in any existing period (increases preserve counters)."""
    if cap < 0:
        raise Rejected("INVALID_AMOUNT")

    def body():
        used = conn.execute(
            "SELECT COALESCE(MAX(c_val+r_val+d_val),0) FROM accounting "
            "WHERE scope_type=? AND scope_id=? AND asset=?", (scope_type, scope_id, asset)
        ).fetchone()[0]
        if cap < used:
            raise Rejected("CAP_BELOW_USAGE", f"cap={cap} usage={used}")
        conn.execute(
            "INSERT INTO scope_caps (scope_type, scope_id, asset, cap) VALUES (?,?,?,?) "
            "ON CONFLICT(scope_type, scope_id, asset) DO UPDATE SET cap=excluded.cap",
            (scope_type, scope_id, asset, cap))
        conn.execute("UPDATE accounting SET cap=?, version=version+1 "
                     "WHERE scope_type=? AND scope_id=? AND asset=?",
                     (cap, scope_type, scope_id, asset))
        return {"scope_type": scope_type, "scope_id": scope_id, "asset": asset,
                "cap": str(cap)}, {}
    return run_command(conn, now, command, "CAP_ADJUSTED", body)


def issue_mandate(conn, *, now: int, d_id: str, owner_ns: str, agent_commit: str,
                  policy_commit: str, not_before: int, expires_at: int,
                  period_anchor: int, period_duration: int, command: dict) -> dict:
    if period_duration <= 0 or expires_at <= not_before:
        raise Rejected("INVALID_MANDATE")

    def body():
        if conn.execute("SELECT 1 FROM policies WHERE policy_commit=?", (policy_commit,)).fetchone() is None:
            raise Rejected("UNKNOWN_POLICY", policy_commit)
        try:
            conn.execute(
                "INSERT INTO mandates (d_id, owner_ns, agent_commit, policy_commit, not_before, "
                "expires_at, revoked, period_anchor, period_duration) VALUES (?,?,?,?,?,?,0,?,?)",
                (d_id, owner_ns, agent_commit, policy_commit, not_before, expires_at,
                 period_anchor, period_duration))
        except sqlite3.IntegrityError as e:
            raise Rejected("MANDATE_EXISTS", str(e))
        return {"d_id": d_id, "owner_ns": owner_ns, "policy_commit": policy_commit,
                "not_before": str(not_before), "expires_at": str(expires_at)}, {"d_id": d_id}
    return run_command(conn, now, command, "MANDATE_ISSUED", body)


def revoke_mandate(conn, *, now: int, d_id: str, command: dict) -> dict:
    def body():
        cur = conn.execute("UPDATE mandates SET revoked=1, version=version+1 WHERE d_id=?", (d_id,))
        if cur.rowcount != 1:
            raise Rejected("UNKNOWN_MANDATE", d_id)
        return {"d_id": d_id}, {}
    return run_command(conn, now, command, "MANDATE_REVOKED", body)


def ensure_scope_period(conn, scope_type: str, scope_id: str, asset: str, period: int) -> None:
    row = conn.execute("SELECT cap FROM scope_caps WHERE scope_type=? AND scope_id=? AND asset=?",
                       (scope_type, scope_id, asset)).fetchone()
    if row is None:
        raise Rejected("NO_SCOPE_CAP", f"{scope_type}:{scope_id}")
    register_scope_period(conn, scope_type, scope_id, asset, period, row[0])


def scope_refs_for_mandate(conn, now: int, d_id: str, asset: str):
    """Derive (owner, policy, delegation) scope refs from the TRUSTED clock;
    the caller never supplies the period (R01 findings F22/F23)."""
    row = conn.execute(
        "SELECT owner_ns, policy_commit, period_anchor, period_duration FROM mandates WHERE d_id=?",
        (d_id,)).fetchone()
    if row is None:
        raise Rejected("UNKNOWN_MANDATE", d_id)
    owner_ns, policy_commit, anchor, duration = row
    k = period_index(now, anchor, duration)
    refs = (ScopeRef("owner", owner_ns, k), ScopeRef("policy", policy_commit, k),
            ScopeRef("delegation", d_id, k))
    for r in refs:
        ensure_scope_period(conn, r.scope_type, r.scope_id, asset, r.period)
    return refs
