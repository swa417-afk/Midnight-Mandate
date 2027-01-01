"""I10 manual recovery of outstanding local-simulator attempts.

Read-only rail queries and qualified observations only. Findings and OPEN owner
escalations are records, not delivery or authority to resolve anything. A
persistent cooperative local freeze is committed before examination.
The existing evidence guard, not this driver, decides what evidence is qualified.
"""
from __future__ import annotations

import json
import sqlite3
import uuid

from . import engine, execution, observations
from .canonical import command_digest
from .errors import Rejected


def _digest(record):
    try:
        return observations.receipt_digest(record)
    except (TypeError, ValueError):
        return None


def _same_transfer(old, new):
    """Compare the stable identity of two transfer observations, not finality."""
    fields = ('kind', 'idempotency_key', 'request_digest', 'op_ref', 'principal',
              'asset', 'from', 'to', 'locator', 'block_height', 'adapter_id',
              'adapter_version', 'finality_rule_id')
    return all(old.get(k) == new.get(k) for k in fields)


def _namespace(conn):
    """Return the validated persistent v1 namespace; never synthesize one."""
    row = conn.execute("SELECT value FROM meta WHERE key='recovery_namespace_v1'").fetchone()
    try:
        value = row[0]
        parsed = uuid.UUID(hex=value)
        if parsed.version != 4 or parsed.hex != value:
            raise ValueError('noncanonical namespace')
    except (TypeError, ValueError, AttributeError, IndexError):
        raise Rejected('LEGACY_RECOVERY_UNSUPPORTED') from None
    return value


def _require_supported(conn):
    """Refuse unversioned stores and incomplete old records, never backfill."""
    _namespace(conn)
    if conn.execute("SELECT value FROM meta WHERE key='recovery_outbox_protocol'").fetchone() != ('2',):
        raise Rejected('LEGACY_RECOVERY_UNSUPPORTED')
    if conn.execute("""SELECT 1 FROM recovery_findings f
        LEFT JOIN escalation_events e ON e.finding_key=f.finding_key
        LEFT JOIN notification_requests q ON q.event_id=e.event_id AND q.state='QUEUED'
        WHERE e.event_id IS NULL OR q.event_id IS NULL LIMIT 1""").fetchone():
        raise Rejected('LEGACY_RECOVERY_UNSUPPORTED')
    if conn.execute("""SELECT 1 FROM escalation_events e
        LEFT JOIN notification_requests q ON q.event_id=e.event_id AND q.state='QUEUED'
        WHERE q.event_id IS NULL LIMIT 1""").fetchone():
        raise Rejected('LEGACY_RECOVERY_UNSUPPORTED')


def _legacy_observe_check(conn, a):
    # The old recovery_observe cache could skip the missing event entirely.
    # Reject it even on a v2-marked store, rather than treating it as migrated.
    if a['receipt_json']:
        receipt = json.loads(a['receipt_json'])
        old = {'cmd': 'recovery_observe', 'attempt_id': a['attempt_id'],
               'outcome': a['status'], 'receipt': receipt}
        if conn.execute('SELECT 1 FROM commands WHERE command_digest=?',
                        (command_digest(old),)).fetchone():
            raise Rejected('LEGACY_RECOVERY_UNSUPPORTED')


def _record_parts(conn, *, aid, op, status, finding, detail, digest, owner):
    identity = {'cmd': 'recovery_finding_namespace_v1', 'store_namespace': _namespace(conn),
                'attempt_id': aid, 'op_id': op,
                'observed_status': status, 'finding': finding, 'detail': detail,
                'evidence_digest': digest}
    key = command_digest(identity)
    result = {'attempt_id': aid, 'op_id': op, 'status': status, 'finding': finding,
              'detail': detail, 'evidence_digest': digest, 'finding_key': key,
              'escalation_owner': owner}
    return identity, key, result


def _record_in_tx(conn, *, now, aid, op, status, finding, detail, digest, owner):
    """Insert immutable event and routing-neutral request under caller's lock."""
    _require_supported(conn)
    identity, key, result = _record_parts(conn, aid=aid, op=op, status=status, finding=finding,
                                          detail=detail, digest=digest, owner=owner)
    existing = conn.execute('SELECT 1 FROM recovery_findings WHERE finding_key=?', (key,)).fetchone()
    if not existing:
        conn.execute('INSERT INTO recovery_findings VALUES (?,?,?,?,?,?,?,?)',
                     (key, aid, op, status, finding, detail, digest, now))
        attempt = conn.execute('SELECT attempt_no,idempotency_key,request_digest FROM executions WHERE attempt_id=?', (aid,)).fetchone()
        reservation = conn.execute('SELECT status,amount,asset FROM reservations WHERE op_id=?', (op,)).fetchone()
        if not conn.execute('SELECT 1 FROM recovery_freezes WHERE op_id=?', (op,)).fetchone():
            raise Rejected('RECOVERY_FREEZE_REQUIRED')
        if not reservation or reservation[0] in ('ResolvedSettled','ResolvedCancelled'):
            raise Rejected('NO_OUTSTANDING_EXPOSURE')
        conn.execute("""INSERT INTO escalation_events
            (event_id,finding_key,op_id,attempt_id,attempt_no,idempotency_key,request_digest,reason,severity,
             evidence_state,evidence_digest,exposure_state,exposure_amount,asset,required_action,created_at,owner_role)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (key,key,op,aid,attempt[0],attempt[1],attempt[2],finding + ': ' + detail,'UNCLASSIFIED',status,
             digest,reservation[0],reservation[1],reservation[2],
             'Review evidence and exposure; determine an authorized manual disposition',now,
             'Recovery and Escalation Controller'))
        conn.execute("INSERT INTO notification_requests VALUES (?,'QUEUED',?)", (key,now))
    conn.execute('INSERT OR IGNORE INTO recovery_escalations VALUES (?,?,?,?)',
                 (key, owner, 'OPEN', now))
    return identity, key, result


def _record(conn, *, now, aid, op, status, finding, detail, digest, owner):
    identity, key, result = _record_parts(conn, aid=aid, op=op, status=status, finding=finding,
                                          detail=detail, digest=digest, owner=owner)
    # Versioned command avoids legacy command cache. Verify even on cache hits.
    _require_supported(conn)
    def body():
        _record_in_tx(conn, now=now, aid=aid, op=op, status=status, finding=finding,
                      detail=detail, digest=digest, owner=owner)
        return ({**identity, 'finding_key': key, 'owner': owner,
                 'escalation_status': 'OPEN', 'notification_state': 'QUEUED'}, {'finding_key': key})
    engine.run_command(conn, now, {'cmd':'recovery_escalation_v2','finding_key':key,'owner':owner},
                       'RECOVERY_ESCALATED', body)
    if not conn.execute('SELECT 1 FROM recovery_escalations WHERE finding_key=? AND owner=?', (key,owner)).fetchone():
        raise Rejected('LEGACY_RECOVERY_UNSUPPORTED')
    return result

def _inspect(conn, adapter, now, aid, op, owner):
    a = execution._load_attempt(conn, aid)
    _legacy_observe_check(conn, a)
    status = a['status']
    old = json.loads(a['receipt_json']) if a['receipt_json'] else None
    if status in ('PREPARED', 'CANCELLED', 'FAILED_NO_EFFECT', 'OBSERVED_FINAL'):
        recorded = status in ('FAILED_NO_EFFECT', 'OBSERVED_FINAL') and old is not None
        return _record(conn, now=now, aid=aid, op=op, status=status,
                       finding='RECORDED_OBSERVATION' if recorded else 'MANUAL_REVIEW',
                       detail='manual disposition required' if recorded else 'no automatic disposition',
                       digest=_digest(old), owner=owner)
    try:
        record = adapter.query(a['idempotency_key'])
    except execution.TRANSPORT_UNAVAILABLE + (OSError, sqlite3.Error):
        return _record(conn, now=now, aid=aid, op=op, status=status,
                       finding='SOURCE_UNAVAILABLE', detail='no new qualified evidence',
                       digest=None, owner=owner)
    outcome, _ = observations.classify(record)
    digest = _digest(record)
    if outcome == 'UNKNOWN':
        return _record(conn, now=now, aid=aid, op=op, status=status,
                       finding='UNRESOLVED', detail='no qualified outcome',
                       digest=digest, owner=owner)
    # Never overwrite known provisional evidence with an incompatible lookup.
    # This is a local conservative check, not complete contradiction handling.
    if old is not None and (not isinstance(old, dict) or not isinstance(record, dict)
                            or not _same_transfer(old, record)):
        return _record(conn, now=now, aid=aid, op=op, status=status,
                       finding='POSSIBLE_CONTRADICTION', detail='prior evidence preserved',
                       digest=digest, owner=owner)
    if status == outcome and _digest(old) == digest:
        return _record(conn, now=now, aid=aid, op=op, status=status,
                       finding='RECORDED_OBSERVATION', detail='manual disposition required',
                       digest=digest, owner=owner)
    hook_started = [False]
    try:
        # record_observation rechecks the pinned simulator policy and current
        # source inside its transaction; no submit/fence/cancel/settle is called.
        def event_hook():
            hook_started[0] = True
            identity, key, _ = _record_parts(conn, aid=aid, op=op, status=outcome,
                finding='RECORDED_OBSERVATION', detail='manual disposition required', digest=digest, owner=owner)
            existed = conn.execute('SELECT 1 FROM recovery_escalations WHERE finding_key=? AND owner=?', (key,owner)).fetchone()
            _record_in_tx(conn, now=now, aid=aid, op=op, status=outcome,
                finding='RECORDED_OBSERVATION', detail='manual disposition required', digest=digest, owner=owner)
            if not existed:
                # A distinct journal event in the SAME observation transaction.
                escalation_digest = engine._command_digest(
                    {'cmd':'recovery_escalation_v2','finding_key':key,'owner':owner})
                jd = engine._append_journal(conn, now, 'RECOVERY_ESCALATED',
                    {**identity, 'finding_key':key, 'owner':owner, 'escalation_status':'OPEN',
                     'notification_state':'QUEUED'}, escalation_digest)
                engine._store_command_result(conn, escalation_digest, now,
                    {'ok':True, 'event_digest':jd, 'finding_key':key})
        execution.record_observation(conn, now=now, attempt_id=aid, outcome=outcome,
                                     receipt=record, command={'cmd': 'recovery_observe_v2',
                                     'attempt_id': aid, 'outcome': outcome, 'receipt': record},
                                     _recovery_hook=event_hook)
    except (Rejected,) + execution.TRANSPORT_UNAVAILABLE as exc:
        if hook_started[0]:
            raise
        detail = exc.code if isinstance(exc, Rejected) else 'SOURCE_UNAVAILABLE'
        return _record(conn, now=now, aid=aid, op=op, status=status,
                       finding='EVIDENCE_NOT_ACCEPTED', detail=detail,
                       digest=digest, owner=owner)
    identity, key, result = _record_parts(conn, aid=aid, op=op, status=outcome, finding='RECORDED_OBSERVATION',
                         detail='manual disposition required', digest=digest, owner=owner)
    if not conn.execute('SELECT 1 FROM notification_requests WHERE event_id=?', (key,)).fetchone():
        raise Rejected('LEGACY_RECOVERY_UNSUPPORTED')
    if not conn.execute('SELECT 1 FROM recovery_escalations WHERE finding_key=? AND owner=?', (key,owner)).fetchone():
        return _record(conn, now=now, aid=aid, op=op, status=outcome,
                       finding='RECORDED_OBSERVATION', detail='manual disposition required',
                       digest=digest, owner=owner)
    return result


def _freeze(conn, now, op):
    def body():
        row = conn.execute("SELECT status FROM reservations WHERE op_id=?", (op,)).fetchone()
        if row is None or row[0] in ("ResolvedSettled", "ResolvedCancelled"):
            raise Rejected("NO_OUTSTANDING_EXPOSURE", op)
        conn.execute("INSERT OR IGNORE INTO recovery_freezes VALUES (?,?)", (op, now))
        return ({"op_id": op, "reason": "manual recovery"}, {})
    return engine.run_command(conn, now, {"cmd": "recovery_freeze", "op_id": op}, "RECOVERY_FREEZE", body)


def recover_outstanding(conn, adapter, *, now: int, escalation_owner: str) -> dict:
    if not isinstance(escalation_owner, str) or not escalation_owner.strip():
        raise ValueError('a named escalation owner is required')
    owner = escalation_owner.strip()
    _require_supported(conn)
    # Snapshot all attempts belonging to unresolved reservations, not just the
    # latest attempt. Terminal reservations/post-finality monitoring are out of scope.
    attempts = conn.execute(
        "SELECT e.attempt_id, e.op_id FROM executions e JOIN reservations r ON r.op_id=e.op_id "
        "WHERE r.status NOT IN ('ResolvedSettled','ResolvedCancelled') "
        "ORDER BY e.op_id, e.attempt_no").fetchall()
    # Lock every scanned operation before any evidence update or finding. If a
    # later phase crashes, the hold remains and another run can resume.
    for op in dict.fromkeys(op for _, op in attempts):
        _freeze(conn, now, op)
    findings = [_inspect(conn, adapter, now, aid, op, owner) for aid, op in attempts]
    return {'mode': 'manual', 'escalation_owner': owner, 'attempts_examined': len(findings),
            'findings': findings}
