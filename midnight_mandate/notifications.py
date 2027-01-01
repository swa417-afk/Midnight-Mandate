"""Manual local-only escalation notification simulator, not authentication.

There is no scheduler, network transport, or resolution capability. Test
identities are caller-supplied assertions and have no security significance.
"""
from __future__ import annotations

import os
import sqlite3
from dataclasses import dataclass

from . import engine
from .errors import Rejected

OWNER_ROLE = 'Recovery and Escalation Controller'


@dataclass(frozen=True)
class TestIdentity:
    """Synthetic identity/roles for tests, NOT authenticated credentials."""
    name: str
    roles: frozenset[str]


def _authorized(identity, *, target=None):
    if (not isinstance(identity, TestIdentity) or not isinstance(identity.name, str)
            or not identity.name.strip() or not isinstance(identity.roles, frozenset)
            or not all(isinstance(r, str) for r in identity.roles) or OWNER_ROLE not in identity.roles or (target is not None and identity.name != target)):
        raise Rejected('TEST_IDENTITY_NOT_AUTHORIZED')


def _text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError('nonblank simulator target required')
    return value.strip()


def _time(value):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError('nonnegative integer simulator time required')
    return value


class SimulatorNotificationAdapter:
    """SQLite-only outbox destination. Never connects to an external service.

    Unique (event,generation) is the simulator's idempotency boundary. Committing
    this separate database and crashing before the coordinator update is safe to
    retry against the *same* simulator file. It models neither human receipt nor
    production-grade exactly-once delivery.
    """
    def __init__(self, path):
        self.path = path
        with sqlite3.connect(path) as db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS simulated_messages (
                event_id TEXT NOT NULL, generation INTEGER NOT NULL,
                target TEXT NOT NULL, PRIMARY KEY(event_id,generation));
              CREATE TABLE IF NOT EXISTS simulated_confirmations (
                event_id TEXT NOT NULL, generation INTEGER NOT NULL,
                confirmation TEXT NOT NULL, PRIMARY KEY(event_id,generation),
                FOREIGN KEY(event_id,generation) REFERENCES simulated_messages(event_id,generation));
            ''')

    def send(self, coordinator, event_id, generation, target):
        # Read through a separate connection: an event or assignment still
        # uncommitted in the caller's transaction cannot authorize delivery.
        if not coordinator.in_transaction:
            raise Rejected('NOTIFICATION_TRANSACTION_REQUIRED')
        path = coordinator.execute('PRAGMA database_list').fetchone()[2]
        if not path:
            raise Rejected('PERSISTENT_COORDINATOR_REQUIRED')
        if os.path.realpath(path) == os.path.realpath(self.path):
            raise Rejected('SIMULATOR_STORE_MUST_BE_SEPARATE')
        with sqlite3.connect(path) as check:
            # Enforce namespace/legacy guards even when the simulator adapter is
            # called directly rather than via the notification facade.
            from .recovery import _require_supported
            check.execute('BEGIN')
            _require_supported(check)
            row = check.execute("""SELECT l.generation,l.state,l.target
                FROM notification_lifecycle l JOIN escalation_events e ON e.event_id=l.event_id
                JOIN notification_requests q ON q.event_id=e.event_id AND q.state='QUEUED'
                JOIN meta m ON m.key='recovery_outbox_protocol' AND m.value='2'
                WHERE l.event_id=? ORDER BY l.id DESC LIMIT 1""", (event_id,)).fetchone()
            if row != (generation,'PENDING',target):
                raise Rejected('COMMITTED_PENDING_ESCALATION_REQUIRED')
        with sqlite3.connect(self.path) as db:
            db.execute('INSERT OR IGNORE INTO simulated_messages VALUES (?,?,?)', (event_id,generation,target))
            row = db.execute('SELECT target FROM simulated_messages WHERE event_id=? AND generation=?', (event_id,generation)).fetchone()
            if row[0] != target:
                raise Rejected('SIMULATOR_IDEMPOTENCY_CONFLICT')

    def confirm_delivery(self, event_id, generation, confirmation):
        confirmation = _text(confirmation)
        with sqlite3.connect(self.path) as db:
            db.execute('PRAGMA foreign_keys=ON')
            if not db.execute('SELECT 1 FROM simulated_messages WHERE event_id=? AND generation=?', (event_id,generation)).fetchone():
                raise Rejected('SIMULATED_MESSAGE_NOT_FOUND')
            db.execute('INSERT OR IGNORE INTO simulated_confirmations VALUES (?,?,?)', (event_id,generation,confirmation))
            row = db.execute('SELECT confirmation FROM simulated_confirmations WHERE event_id=? AND generation=?', (event_id,generation)).fetchone()
            if row[0] != confirmation:
                raise Rejected('CONFIRMATION_CONFLICT')

    def confirmed(self, event_id, generation, confirmation):
        with sqlite3.connect(self.path) as db:
            return bool(db.execute('SELECT 1 FROM simulated_confirmations WHERE event_id=? AND generation=? AND confirmation=?',
                                   (event_id,generation,confirmation)).fetchone())


def _require_request(conn, event_id):
    from .recovery import _require_supported
    _require_supported(conn)
    if not conn.execute("SELECT 1 FROM notification_requests WHERE event_id=? AND state='QUEUED'", (event_id,)).fetchone():
        raise Rejected('QUEUED_REQUEST_REQUIRED')


def _current(conn, event_id):
    _require_request(conn, event_id)
    row = conn.execute('SELECT generation,state,target,at FROM notification_lifecycle WHERE event_id=? ORDER BY id DESC LIMIT 1', (event_id,)).fetchone()
    if row is None:
        raise Rejected('NOTIFICATION_NOT_CONFIGURED')
    return row


def _append(conn, event_id, generation, state, target, now, detail):
    latest = conn.execute('SELECT at FROM notification_lifecycle WHERE event_id=? ORDER BY id DESC LIMIT 1', (event_id,)).fetchone()
    if latest is not None and now < latest[0]:
        raise Rejected('TIME_MOVED_BACKWARDS')
    conn.execute('INSERT INTO notification_lifecycle(event_id,generation,state,target,at,detail) VALUES (?,?,?,?,?,?)',
                 (event_id,generation,state,target,now,detail))


def configure(conn, *, event_id, now, timeout, primary, backup, secondary):
    now = _time(now)
    _require_request(conn, event_id)
    if not isinstance(timeout, int) or isinstance(timeout,bool) or timeout <= 0:
        raise ValueError('explicit positive timeout required')
    primary, backup, secondary = map(_text, (primary,backup,secondary))
    if len({primary,backup,secondary}) != 3:
        raise ValueError('simulator targets must be distinct')
    command = {'cmd':'notification_configure','event_id':event_id,'timeout':timeout,
               'primary':primary,'backup':backup,'secondary':secondary}
    def body():
        _require_request(conn, event_id)
        event = conn.execute('SELECT created_at FROM escalation_events WHERE event_id=?',(event_id,)).fetchone()
        if event is None:
            raise Rejected('ESCALATION_NOT_FOUND')
        if now < event[0]:
            raise Rejected('TIME_MOVED_BACKWARDS')
        if conn.execute('SELECT 1 FROM notification_configs WHERE event_id=?',(event_id,)).fetchone():
            raise Rejected('NOTIFICATION_ALREADY_CONFIGURED')
        conn.execute('INSERT INTO notification_configs VALUES (?,?,?,?,?,?)', (event_id,timeout,primary,backup,secondary,now))
        _append(conn,event_id,0,'PENDING',primary,now,'configured')
        return ({'event_id':event_id,'generation':0,'state':'PENDING','target':primary,'timeout':timeout}, {})
    return engine.run_command(conn, now, command, 'NOTIFICATION_PENDING', body)


def send(conn, adapter, *, event_id, now, crash_after_simulator=False):
    now = _time(now)
    if type(adapter) is not SimulatorNotificationAdapter:
        raise ValueError('only the explicit local simulator adapter is permitted')
    # Serialize assignment/timeout/ack with simulator send. Escalation event was
    # committed in an earlier transaction; it is checked again before send.
    engine._tx(conn)
    try:
        if not conn.execute('SELECT 1 FROM escalation_events WHERE event_id=?',(event_id,)).fetchone():
            raise Rejected('ESCALATION_NOT_FOUND')
        generation,state,target,assigned_at = _current(conn,event_id)
        if now < assigned_at:
            raise Rejected('TIME_MOVED_BACKWARDS')
        if state != 'PENDING':
            conn.rollback()
            return {'state':state,'generation':generation,'target':target,'sent':False}
        adapter.send(conn,event_id,generation,target)
        if crash_after_simulator:
            raise RuntimeError('simulated crash after simulator write')
        _append(conn,event_id,generation,'SENT',target,now,'simulator accepted')
        command = {'cmd':'notification_sent','event_id':event_id,'generation':generation}
        digest = engine._command_digest(command)
        engine._append_journal(conn,now,'NOTIFICATION_SENT',{'event_id':event_id,'generation':generation,'target':target},digest)
        engine._store_command_result(conn,digest,now,{'ok':True})
        conn.commit()
        return {'state':'SENT','generation':generation,'target':target,'sent':True}
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise


def delivered(conn, adapter, *, event_id, now, confirmation, generation=None):
    """Record a synthetic receipt without changing a later handoff state.

    Pass generation explicitly for an old assignment. A receipt after SENT is a
    separate journal event, not a transition back from ACKNOWLEDGED or a later
    generation. The simulator confirmation is not evidence of real delivery.
    """
    now = _time(now); confirmation = _text(confirmation)
    if type(adapter) is not SimulatorNotificationAdapter:
        raise ValueError('only the explicit local simulator adapter is permitted')
    if generation is not None and (not isinstance(generation, int) or isinstance(generation, bool) or generation < 0):
        raise ValueError('nonnegative integer generation required')
    expected = _current(conn,event_id)[0] if generation is None else generation
    def body():
        current,state,target,latest_at = _current(conn,event_id)
        if now < latest_at:
            raise Rejected('TIME_MOVED_BACKWARDS')
        sent = conn.execute("SELECT target,at FROM notification_lifecycle WHERE event_id=? AND generation=? AND state='SENT'", (event_id,expected)).fetchone()
        if sent is None:
            raise Rejected('NOT_SENT')
        if now < sent[1]:
            raise Rejected('TIME_MOVED_BACKWARDS')
        if not adapter.confirmed(event_id,expected,confirmation):
            raise Rejected('CONFIRMATION_REQUIRED')
        # Never append a late DELIVERED as the current lifecycle state.
        late = current != expected or state != 'SENT'
        if not late:
            _append(conn,event_id,expected,'DELIVERED',sent[0],now,confirmation)
        return ({'event_id':event_id,'generation':expected,'target':sent[0],
                 'confirmation':confirmation,'late':late}, {})
    return engine.run_command(conn,now,{'cmd':'notification_delivered','event_id':event_id,'generation':expected,'confirmation':confirmation},'NOTIFICATION_DELIVERED',body)


def acknowledge(conn, *, event_id, now, identity, accept, generation=None):
    """Assert synthetic acceptance; commit denial evidence before rejecting.

    The caller must bind explicit acceptance to the assigned generation.
    Each identical denied request at the same simulator time is deduplicated.
    A failed audit write fails closed rather than claiming a durable denial.
    """
    now = _time(now)
    name = identity.name if isinstance(identity, TestIdentity) and isinstance(identity.name, str) else None
    roles = identity.roles if isinstance(identity, TestIdentity) else None
    valid_roles = isinstance(roles, frozenset) and all(isinstance(r, str) for r in roles)
    roles_list = sorted(roles) if valid_roles else []
    engine._tx(conn)
    rejection = None
    try:
        requested_generation = generation if type(generation) is int and generation >= 0 else None
        current_generation,state,target,_ = _current(conn,event_id)
        if generation is None:
            rejection = 'ACK_GENERATION_REQUIRED'
        elif requested_generation is None:
            rejection = 'INVALID_ACK_GENERATION'
        elif requested_generation != current_generation:
            rejection = 'STALE_GENERATION'
        elif accept is not True:
            rejection = 'EXPLICIT_ACCEPTANCE_REQUIRED'
        else:
            try:
                _authorized(identity,target=target)
            except Rejected as exc:
                rejection = exc.code
        if rejection:
            command = {'cmd':'notification_ack_denied','event_id':event_id,'generation':current_generation,
                       'requested_generation':requested_generation,'name':name,'roles':roles_list,'roles_valid':valid_roles,
                       'accepted':accept is True,'reason':rejection,'now':now}
            digest, cached = engine._get_or_dedupe(conn,command)
            if cached is None:
                payload = {'event_id':event_id,'generation':current_generation,'target':target,
                           'requested_generation':requested_generation,'asserted_name':name,'asserted_roles':roles_list,
                           'explicit_acceptance':accept is True,'reason':rejection}
                jd = engine._append_journal(conn,now,'NOTIFICATION_ACK_REJECTED',payload,digest)
                engine._store_command_result(conn,digest,now,{'ok':False,'event_digest':jd,'reason':rejection})
            conn.commit()
        else:
            command = {'cmd':'notification_ack','event_id':event_id,'generation':current_generation,'identity':identity.name}
            digest, cached = engine._get_or_dedupe(conn,command)
            if cached is not None:
                conn.rollback()
                return cached
            if state not in ('SENT','DELIVERED','UNACKNOWLEDGED'):
                raise Rejected('NOT_ACKNOWLEDGEABLE')
            _append(conn,event_id,current_generation,'ACKNOWLEDGED',target,now,'explicit test-only acceptance by '+identity.name)
            payload = {'event_id':event_id,'generation':current_generation,'target':target,'identity':identity.name}
            jd = engine._append_journal(conn,now,'NOTIFICATION_ACKNOWLEDGED',payload,digest)
            result = {'ok':True,'event_digest':jd}
            engine._store_command_result(conn,digest,now,result)
            conn.commit()
            return result
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    raise Rejected(rejection)


def check_timeout(conn, *, event_id, now):
    """Manually poll the configured deadline and atomically start next routing."""
    now = _time(now)
    expected_generation = _current(conn,event_id)[0]
    # A repeated poll at the instant it routed returns the previous result.
    if expected_generation:
        previous = {'cmd':'notification_timeout','event_id':event_id,'generation':expected_generation-1,'now':now}
        _, cached = engine._get_or_dedupe(conn,previous)
        if cached is not None:
            return cached
    def body():
        generation,state,target,_ = _current(conn,event_id)
        if generation != expected_generation:
            raise Rejected('STALE_GENERATION')
        if state not in ('PENDING','SENT','DELIVERED'):
            raise Rejected('TIMEOUT_NOT_APPLICABLE')
        assigned = conn.execute("SELECT at FROM notification_lifecycle WHERE event_id=? AND generation=? AND state='PENDING'",(event_id,generation)).fetchone()[0]
        cfg = conn.execute('SELECT timeout,primary_target,backup_target,secondary_target FROM notification_configs WHERE event_id=?',(event_id,)).fetchone()
        timeout,primary,backup,secondary = cfg
        if now < assigned + timeout:
            raise Rejected('DEADLINE_NOT_REACHED')
        _append(conn,event_id,generation,'UNACKNOWLEDGED',target,now,'configured deadline elapsed')
        next_target = backup if target == primary else secondary if target == backup else None
        if next_target is not None:
            _append(conn,event_id,generation,'REASSIGNED',target,now,'configured timeout route to '+next_target)
            _append(conn,event_id,generation+1,'PENDING',next_target,now,'configured timeout route')
        return ({'event_id':event_id,'generation':generation,'target':target,
                 'deadline':assigned+timeout,'next_target':next_target},
                {'next_target':next_target,'next_generation':generation+1 if next_target else None})
    return engine.run_command(conn,now,{'cmd':'notification_timeout','event_id':event_id,'generation':expected_generation,'now':now},'NOTIFICATION_UNACKNOWLEDGED',body)


def reassign(conn, *, event_id, now, identity, target):
    now = _time(now); target = _text(target); _authorized(identity)
    generation = _current(conn,event_id)[0]
    def body():
        current_generation,state,old,_ = _current(conn,event_id)
        if current_generation != generation:
            raise Rejected('STALE_GENERATION')
        if state != 'UNACKNOWLEDGED':
            raise Rejected('NOT_UNACKNOWLEDGED')
        cfg = conn.execute('SELECT backup_target,secondary_target FROM notification_configs WHERE event_id=?',(event_id,)).fetchone()
        if target not in cfg or target == old:
            raise Rejected('INVALID_REASSIGNMENT_TARGET')
        _append(conn,event_id,generation,'REASSIGNED',old,now,'assigned to '+target+' by '+identity.name)
        _append(conn,event_id,generation+1,'PENDING',target,now,'reassigned')
        return ({'event_id':event_id,'generation':generation+1,'from':old,'target':target,'identity':identity.name}, {})
    # A distinct generation is required even when reusing a backup target later.
    return engine.run_command(conn,now,{'cmd':'notification_reassign','event_id':event_id,'generation':generation,'target':target,'identity':identity.name},'NOTIFICATION_REASSIGNED',body)
