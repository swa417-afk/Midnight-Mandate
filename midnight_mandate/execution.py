"""Execution attempts: outbox -> dispatch marker -> external call -> observation
-> reconcile -> settle.

Safety rules enforced here (each has a test in tests/test_execution.py):
  * The dispatch marker is committed BEFORE the external call. A crash after it
    leaves an attempt in DISPATCHING that is reconciled, never blindly resent.
  * Timeout, unavailable transport and absence are not proof of no effect.
    The attempt holds exposure and cannot be resent or cancelled until qualified
    evidence resolves it. A bare rejection is not such evidence.
  * Settlement (C increases) requires an exact, ADAPTER_FINAL receipt bound to
    this operation, principal, asset, payer and recipient, plus a globally
    unique locator that excludes the adapter identity.
"""
from __future__ import annotations

import json

from . import engine
from .adapter import AdapterConflict, AdapterRejected, AdapterTimeout, request_digest
from .engine import Rejected

TERMINAL = ("OBSERVED_FINAL", "FAILED_NO_EFFECT", "CANCELLED")
VOID = ("FAILED_NO_EFFECT", "CANCELLED")
TRANSPORT_UNAVAILABLE = (AdapterTimeout, TimeoutError, ConnectionError)


class SimulatedCrash(Exception):
    """Raised by fault hooks to emulate the coordinator process dying."""


locator_key = engine.locator_key  # single definition; adapter identity is not part of the key (MM-VS-26)


def _check_dispatch_authority(conn, now, d_id, payment_deadline):
    m = conn.execute("SELECT revoked, not_before, expires_at FROM mandates WHERE d_id=?", (d_id,)).fetchone()
    if m is None:
        raise Rejected("UNKNOWN_MANDATE", d_id)
    revoked, not_before, expires_at = m
    if revoked:
        raise Rejected("REVOKED")
    if not (not_before <= now < expires_at):
        raise Rejected("EXPIRED_OR_NOT_YET_VALID")
    if now >= payment_deadline:
        raise Rejected("PAYMENT_DEADLINE_PASSED")


def _load_attempt(conn, attempt_id):
    row = conn.execute("SELECT attempt_id, op_id, attempt_no, idempotency_key, request_json, "
                       "request_digest, status, receipt_json, version FROM executions WHERE attempt_id=?",
                       (attempt_id,)).fetchone()
    if row is None:
        raise Rejected("UNKNOWN_ATTEMPT", attempt_id)
    keys = ("attempt_id", "op_id", "attempt_no", "idempotency_key", "request_json", "request_digest",
            "status", "receipt_json", "version")
    return dict(zip(keys, row))


def attempt_status(conn, attempt_id):
    return _load_attempt(conn, attempt_id)["status"]


def prepare_execution(conn, *, now: int, op_id: str, command: dict, rail_binding: dict | None = None) -> dict:
    """Durable outbox item. Nothing external happens here.

    Ticket I04: when rail_binding is supplied the persisted request includes
    the rail/network identity and the authority context (mandate, commitment),
    all covered by the request digest, so the binding is immutable and
    rail-scoped. The binding is written once at PREPARED and never updated.
    """
    def body():
        engine.require_unfrozen(conn, op_id)
        r = conn.execute(
            "SELECT r.status, r.amount, r.asset, r.d_id, c.payer, c.provider, c.payment_deadline, "
            "r.commitment_id FROM reservations r JOIN commitments c ON c.commitment_id = r.commitment_id "
            "WHERE r.op_id=?", (op_id,)).fetchone()
        if r is None:
            raise Rejected("UNKNOWN_OP", op_id)
        status, amount, asset, d_id, payer, provider, pay_deadline, commitment_id = r
        if status != "AuthorizedReserved":
            raise Rejected("BAD_STATE", status)
        _check_dispatch_authority(conn, now, d_id, pay_deadline)
        live = conn.execute("SELECT COUNT(*) FROM executions WHERE op_id=? "
                            "AND status NOT IN ('FAILED_NO_EFFECT','CANCELLED')", (op_id,)).fetchone()[0]
        if live:
            raise Rejected("ATTEMPT_ACTIVE", "previous attempt not proven void")
        from .evidence import verify_void_attempts
        verify_void_attempts(conn,op_id)
        n = conn.execute("SELECT COALESCE(MAX(attempt_no),0)+1 FROM executions WHERE op_id=?",
                         (op_id,)).fetchone()[0]
        attempt_id, key = f"{op_id}#{n}", f"idem:{op_id}:{n}"
        request = {"op_id": op_id, "from": payer, "to": provider, "amount": amount, "asset": asset}
        if rail_binding is not None:
            # Immutable rail/authority context inside the digest (ticket I04).
            request["rail"] = dict(rail_binding)
            request["authority"] = {"d_id": d_id, "commitment_id": commitment_id}
        digest = request_digest(request)
        conn.execute("INSERT INTO executions (attempt_id, op_id, attempt_no, idempotency_key, request_json, "
                     "request_digest, status) VALUES (?,?,?,?,?,?, 'PREPARED')",
                     (attempt_id, op_id, n, key, json.dumps(request, sort_keys=True), digest))
        return ({"operation_id": op_id, "execution_id": attempt_id, "idempotency_key": key,
                 "request_digest": digest, "prior_attempt_id": f"{op_id}#{n-1}" if n > 1 else None},
                {"attempt_id": attempt_id})
    return engine.run_command(conn, now, command, "EXECUTION_PREPARED", body)


def record_observation(conn, *, now: int, attempt_id: str, outcome: str, receipt, command: dict, _recovery_hook=None) -> dict:
    if outcome not in ("UNKNOWN", "FAILED_NO_EFFECT", "OBSERVED_PROVISIONAL", "OBSERVED_FINAL"):raise Rejected("BAD_OUTCOME")

    def body():
        a = _load_attempt(conn, attempt_id)
        if a["status"] not in ("DISPATCHING", "UNKNOWN", "OBSERVED_PROVISIONAL"):
            raise Rejected("BAD_STATE", a["status"])
        from .evidence import verify_observation
        verify_observation(conn,attempt_id,outcome,receipt)
        ext = locator_key(receipt["locator"]) if receipt and receipt.get("kind")=="TRANSFER" else None
        conn.execute("UPDATE executions SET status=?, receipt_json=?, external_ref=?, version=version+1 "
                     "WHERE attempt_id=?",
                     (outcome, json.dumps(receipt, sort_keys=True) if receipt else None, ext, attempt_id))
        # Ticket I06: append-only observation record with source context, same txn.
        from .observations import classify, persist as persist_observation
        persist_observation(conn, attempt_id=attempt_id, op_id=a["op_id"], now=now,
                            outcome=outcome, rationale=classify(receipt)[1],
                            receipt=receipt)
        if _recovery_hook is not None:
            _recovery_hook()  # same transaction; exception rolls back observation too
        return ({"operation_id": a["op_id"], "execution_id": attempt_id, "outcome": outcome,
                 "locator": ext, "finality": receipt.get("finality_status") if receipt else None},
                {"attempt_id": attempt_id, "status": outcome})
    return engine.run_command(conn, now, command, "EXECUTION_OBSERVED", body)


def _observe(conn, now, attempt_id, outcome, receipt):
    return record_observation(
        conn, now=now, attempt_id=attempt_id, outcome=outcome, receipt=receipt,
        command={"cmd": "observe", "attempt_id": attempt_id, "outcome": outcome, "t": now,
                 "receipt": receipt})


def dispatch_execution(conn, adapter, *, now: int, attempt_id: str, crash=None) -> dict:
    """Phase 1: commit the dispatch marker. Phase 2: call the adapter (outside any
    DB transaction). `crash` in {'after_marker','after_adapter'} emulates the
    coordinator dying at that boundary."""
    from .adapter import FakeLedgerAdapter
    from .evidence import trusted_rail
    import os
    if type(adapter) is not FakeLedgerAdapter:
        raise Rejected("UNSUPPORTED_SIMULATOR_ADAPTER")
    trusted, _ = trusted_rail(conn)
    if os.path.realpath(adapter.path) != os.path.realpath(trusted.path) or adapter.identity() != trusted.identity():
        raise Rejected("RAIL_IDENTITY_CHANGED")
    a = _load_attempt(conn, attempt_id)
    if a["status"] != "PREPARED":
        # Marker already written (or attempt terminal): never resend blindly.
        return {"ok": True, "attempt_id": attempt_id, "status": a["status"], "sent": False}

    claimed = False

    def body():
        nonlocal claimed
        cur = _load_attempt(conn, attempt_id)
        engine.require_unfrozen(conn, cur["op_id"])
        if cur["status"] != "PREPARED":
            raise Rejected("BAD_STATE", cur["status"])
        r = conn.execute(
            "SELECT r.status, r.d_id, c.payment_deadline FROM reservations r "
            "JOIN commitments c ON c.commitment_id = r.commitment_id WHERE r.op_id=?",
            (cur["op_id"],)).fetchone()
        if r[0] != "AuthorizedReserved":
            raise Rejected("BAD_STATE", r[0])
        _check_dispatch_authority(conn, now, r[1], r[2])
        conn.execute("UPDATE executions SET status='DISPATCHING', version=version+1 WHERE attempt_id=?",
                     (attempt_id,))
        claimed = True
        return ({"operation_id": cur["op_id"], "execution_id": attempt_id,
                 "idempotency_key": cur["idempotency_key"], "request_digest": cur["request_digest"]}, {})
    engine.run_command(conn, now, {"cmd": "dispatch", "attempt_id": attempt_id}, "EXECUTION_DISPATCHED", body)

    # A concurrent caller can receive the cached dispatch command result.
    # Only the invocation that committed the marker may call the adapter.
    if not claimed:
        return {"ok": True, "attempt_id": attempt_id,
                "status": attempt_status(conn, attempt_id), "sent": False}

    if crash == "after_marker":
        raise SimulatedCrash("coordinator died after dispatch marker, before external call")

    request = json.loads(a["request_json"])
    # The marker transaction orders authorization of local dispatch against
    # revocation. Recheck at handoff to catch commits after the marker. This
    # snapshot is not atomic with submit; the simulator itself takes the shared
    # coordinator write lock across the effect and checks recovery freeze.
    handoff = conn.execute(
        "SELECT e.status, r.status, m.revoked FROM executions e "
        "JOIN reservations r ON r.op_id=e.op_id "
        "JOIN mandates m ON m.d_id=r.d_id WHERE e.attempt_id=?",
        (attempt_id,),
    ).fetchone()
    if handoff != ("DISPATCHING", "AuthorizedReserved", 0):
        status = handoff[0] if handoff is not None else attempt_status(conn, attempt_id)
        # A committed marker is not no-effect evidence. Leave it and the
        # exposure intact for explicit reconciliation, even if we did not send.
        reason = "REVOKED" if handoff is not None and handoff[2] else "HANDOFF_NOT_AUTHORIZED"
        return {"ok": True, "attempt_id": attempt_id, "status": status,
                "sent": False, "reason": reason}

    try:
        rec = adapter.submit(a["idempotency_key"], request)
    except AdapterRejected:
        if conn.execute("SELECT 1 FROM recovery_freezes WHERE op_id=?", (a["op_id"],)).fetchone():
            return {"ok": True, "attempt_id": attempt_id, "status": attempt_status(conn, attempt_id),
                    "sent": False, "reason": "RECOVERY_FROZEN"}
        # A rejection alone is not proof. Query only: do not automatically
        # create a fence. Some simulator rejections already wrote a tombstone.
        try:
            rec = adapter.query(a["idempotency_key"])
        except TRANSPORT_UNAVAILABLE:
            rec = None
    except TRANSPORT_UNAVAILABLE + (AdapterConflict,):
        rec = None

    else:
        if crash == "after_adapter":
            raise SimulatedCrash("coordinator died after the adapter applied the transfer")
    from .observations import classify
    outcome = classify(rec)[0]
    _observe(conn, now, attempt_id, outcome, rec if outcome != "UNKNOWN" else None)
    return {"ok": True, "attempt_id": attempt_id, "status": outcome, "sent": True}


def reconcile_attempt(conn, adapter, *, now: int, attempt_id: str) -> dict:
    """Ask the adapter what happened for this immutable key. Never invents failure:
    'no knowledge' stays UNKNOWN."""
    a = _load_attempt(conn, attempt_id)
    if a["status"] in TERMINAL or a["status"] == "PREPARED":
        return {"ok": True, "attempt_id": attempt_id, "status": a["status"], "changed": False}
    try:
        q = adapter.query(a["idempotency_key"])
    except TRANSPORT_UNAVAILABLE:
        # No new evidence: keep any known provisional receipt. Mark a bare
        # dispatch as UNKNOWN without releasing its reservation.
        if a["status"] == "DISPATCHING":
            _observe(conn, now, attempt_id, "UNKNOWN", None)
            return {"ok": True, "attempt_id": attempt_id, "status": "UNKNOWN", "changed": True}
        return {"ok": True, "attempt_id": attempt_id, "status": a["status"], "changed": False}
    from .observations import classify, receipt_digest
    outcome, _ = classify(q)
    receipt = q if outcome != "UNKNOWN" else None
    # Ticket I06: do not re-record an observation whose outcome and receipt are
    # both unchanged (lifecycle-review finding: repeated identical reports must
    # not manufacture new events).
    stored_digest = None
    if a["receipt_json"]:
        stored_digest = receipt_digest(json.loads(a["receipt_json"]))
    if outcome == a["status"] and receipt_digest(receipt) == stored_digest and receipt is not None:
        return {"ok": True, "attempt_id": attempt_id, "status": a["status"], "changed": False}
    if outcome == a["status"] and receipt is None:
        return {"ok": True, "attempt_id": attempt_id, "status": a["status"], "changed": False}
    _observe(conn, now, attempt_id, outcome, receipt)
    return {"ok": True, "attempt_id": attempt_id, "status": outcome, "changed": True}


def resolve_no_effect(conn, adapter, *, now: int, attempt_id: str) -> dict:
    """Authoritative no-effect: fence the key at the adapter. If a transfer already
    exists the fence reveals it (and it is observed instead); otherwise a tombstone
    makes the attempt permanently unable to execute, which permits a retry."""
    a = _load_attempt(conn, attempt_id)
    if a["status"] in TERMINAL or a["status"] == "PREPARED":
        return {"ok": True, "attempt_id": attempt_id, "status": a["status"], "changed": False}
    try:
        engine._tx(conn)
        try:
            engine.require_unfrozen(conn, a["op_id"])
            q = adapter.fence(a["idempotency_key"],a["request_digest"], coordinator=conn)
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
    except TRANSPORT_UNAVAILABLE:
        # No new evidence: keep any known provisional receipt. Mark a bare
        # dispatch as UNKNOWN without releasing its reservation.
        if a["status"] == "DISPATCHING":
            _observe(conn, now, attempt_id, "UNKNOWN", None)
            return {"ok": True, "attempt_id": attempt_id, "status": "UNKNOWN", "changed": True}
        return {"ok": True, "attempt_id": attempt_id, "status": a["status"], "changed": False}
    from .observations import classify
    outcome, _ = classify(q)
    receipt = q if outcome != "UNKNOWN" else None
    _observe(conn, now, attempt_id, outcome, receipt)
    return {"ok": True, "attempt_id": attempt_id, "status": outcome, "changed": True}


def settle_from_attempt(conn, *, now: int, attempt_id: str, command: dict) -> dict:
    """Settle one operation from its recorded final receipt. All receipt checks live in
    engine.settle_intent so no caller can bypass them."""
    a = _load_attempt(conn, attempt_id)
    if a["status"] != "OBSERVED_FINAL" or not a["receipt_json"]:
        raise Rejected("NOT_FINAL", a["status"])
    rc = json.loads(a["receipt_json"])
    r = conn.execute(
        "SELECT r.asset, c.payer, c.provider FROM reservations r "
        "JOIN commitments c ON c.commitment_id = r.commitment_id WHERE r.op_id=?",
        (a["op_id"],)).fetchone()
    asset, payer, provider = r
    return engine.settle_intent(
        conn, now=now, op_id=a["op_id"], asset=asset, locator=locator_key(rc["locator"]),
        payer_account=f"{payer}:book", provider_account=f"{provider}:book", command=command)
