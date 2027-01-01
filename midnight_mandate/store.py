"""SQLite schema for the Midnight Mandate R02 reference engine.

Addresses, explicitly, several F15-F29 findings from the R01 source audit:

  F16 (critical): all three accounting scope types shared one primary-key
      namespace -> here every scope row is keyed (scope_type, scope_id,
      asset, period), so an owner "o1" and a delegation "o1" cannot collide.
  F27: R01 hardcoded the asset as USDM -> every accounting/financial row
      here carries an explicit `asset` column.
  F28: no foreign-key constraints -> enabled below and enforced per spec
      section 3 ("Use SQLite foreign keys enabled, unique constraints,
      checked integer arithmetic, and serialized write transaction").
  F15: snapshot() excluded owner/policy/delegation tables -> there is no
      snapshot() shortcut here at all; `reconcile.py` (separate module,
      not yet written -- see README) is required to rebuild state from the
      journal + immutable reservation history per spec section 3's
      reconciliation requirement, not from a cached snapshot.

This is a reference model, not Midnight's ledger. See
midnight_mandate/README.md for exactly what is and is not implemented.
"""
from __future__ import annotations

import sqlite3
import uuid

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS commands (
    command_digest TEXT PRIMARY KEY,
    result_json     TEXT NOT NULL,
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mandates (
    d_id            TEXT PRIMARY KEY,
    owner_ns        TEXT NOT NULL,
    agent_commit    TEXT NOT NULL,
    policy_commit   TEXT NOT NULL,
    not_before      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    revoked         INTEGER NOT NULL DEFAULT 0,
    version         INTEGER NOT NULL DEFAULT 0,
    period_anchor   INTEGER NOT NULL DEFAULT 0,
    period_duration INTEGER NOT NULL DEFAULT 1000000000 CHECK (period_duration > 0)
);

CREATE TABLE IF NOT EXISTS policies (
    policy_commit   TEXT PRIMARY KEY,
    owner_ns        TEXT NOT NULL,
    asset           TEXT NOT NULL,
    max_tx_value    INTEGER NOT NULL CHECK (max_tx_value >= 0),
    active          INTEGER NOT NULL DEFAULT 1
);

-- F16 fix: scope rows are namespaced by (scope_type, scope_id, asset,
-- period) so owner/policy/delegation ids can never collide.
CREATE TABLE IF NOT EXISTS accounting (
    scope_type      TEXT NOT NULL CHECK (scope_type IN ('owner','policy','delegation')),
    scope_id        TEXT NOT NULL,
    asset           TEXT NOT NULL,
    period          INTEGER NOT NULL,
    cap             INTEGER NOT NULL CHECK (cap >= 0),
    a_val           INTEGER NOT NULL DEFAULT 0 CHECK (a_val >= 0),
    c_val           INTEGER NOT NULL DEFAULT 0 CHECK (c_val >= 0),
    r_val           INTEGER NOT NULL DEFAULT 0 CHECK (r_val >= 0),
    d_val           INTEGER NOT NULL DEFAULT 0 CHECK (d_val >= 0),
    version         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scope_type, scope_id, asset, period)
);

CREATE TABLE IF NOT EXISTS commitments (
    commitment_id   TEXT PRIMARY KEY,
    terms_digest    TEXT NOT NULL,
    payer           TEXT NOT NULL,
    provider        TEXT NOT NULL,
    price           INTEGER NOT NULL CHECK (price >= 0),
    asset           TEXT NOT NULL,
    service_deadline  INTEGER NOT NULL,
    payment_deadline  INTEGER NOT NULL,
    state           TEXT NOT NULL,
    version         INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reservations (
    op_id           TEXT PRIMARY KEY,
    commitment_id   TEXT NOT NULL REFERENCES commitments(commitment_id),
    d_id            TEXT NOT NULL REFERENCES mandates(d_id),
    amount          INTEGER NOT NULL CHECK (amount > 0),
    asset           TEXT NOT NULL,
    owner_scope     TEXT NOT NULL,
    policy_scope    TEXT NOT NULL,
    delegation_scope TEXT NOT NULL,
    period          INTEGER NOT NULL,
    status          TEXT NOT NULL,
    nonce           TEXT NOT NULL UNIQUE,
    version         INTEGER NOT NULL DEFAULT 0
);

-- Outbox + attempt record in one row: PREPARED is the durable outbox item,
-- DISPATCHING is the persisted dispatch marker written BEFORE the external call.
CREATE TABLE IF NOT EXISTS executions (
    attempt_id      TEXT PRIMARY KEY,
    op_id           TEXT NOT NULL REFERENCES reservations(op_id),
    attempt_no      INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_json    TEXT NOT NULL,
    request_digest  TEXT NOT NULL,
    status          TEXT NOT NULL,
    external_ref    TEXT,
    receipt_json    TEXT,
    version         INTEGER NOT NULL DEFAULT 0,
    UNIQUE (op_id, attempt_no)
);

-- Caps per scope; per-period accounting rows are derived lazily from these.
CREATE TABLE IF NOT EXISTS scope_caps (
    scope_type      TEXT NOT NULL CHECK (scope_type IN ('owner','policy','delegation')),
    scope_id        TEXT NOT NULL,
    asset           TEXT NOT NULL,
    cap             INTEGER NOT NULL CHECK (cap >= 0),
    PRIMARY KEY (scope_type, scope_id, asset)
);

CREATE TABLE IF NOT EXISTS counters (
    name            TEXT PRIMARY KEY,
    n               INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL
);

-- A namespace is assigned once, only as part of atomic pristine initialization.
-- Cooperative local storage only; these guards do not defend against tampering.
CREATE TRIGGER IF NOT EXISTS recovery_namespace_no_replace BEFORE INSERT ON meta
WHEN NEW.key='recovery_namespace_v1' AND EXISTS(SELECT 1 FROM meta WHERE key=NEW.key)
BEGIN SELECT RAISE(ABORT,'immutable recovery namespace'); END;
CREATE TRIGGER IF NOT EXISTS recovery_namespace_no_update BEFORE UPDATE ON meta
WHEN OLD.key='recovery_namespace_v1' OR NEW.key='recovery_namespace_v1'
BEGIN SELECT RAISE(ABORT,'immutable recovery namespace'); END;
CREATE TRIGGER IF NOT EXISTS recovery_namespace_no_delete BEFORE DELETE ON meta
WHEN OLD.key='recovery_namespace_v1'
BEGIN SELECT RAISE(ABORT,'immutable recovery namespace'); END;

CREATE TABLE IF NOT EXISTS financial_postings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    op_id           TEXT NOT NULL REFERENCES reservations(op_id),
    locator         TEXT NOT NULL UNIQUE,
    debit_account   TEXT NOT NULL,
    credit_account  TEXT NOT NULL,
    amount          INTEGER NOT NULL CHECK (amount > 0),
    asset           TEXT NOT NULL,
    grade           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id      TEXT NOT NULL REFERENCES executions(attempt_id),
    op_id           TEXT NOT NULL REFERENCES reservations(op_id),
    observed_at     INTEGER NOT NULL,
    outcome         TEXT NOT NULL,
    rationale       TEXT NOT NULL,
    source_adapter_id TEXT,
    source_adapter_version TEXT,
    receipt_digest  TEXT
);

-- Legacy I10 findings and owner labels; authoritative facts, local freezes,
-- and notification lifecycle are separate tables below.
CREATE TABLE IF NOT EXISTS recovery_findings (
    finding_key TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL REFERENCES executions(attempt_id),
    op_id TEXT NOT NULL REFERENCES reservations(op_id),
    observed_status TEXT NOT NULL,
    finding TEXT NOT NULL,
    detail TEXT NOT NULL,
    evidence_digest TEXT,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_escalations (
    finding_key TEXT NOT NULL REFERENCES recovery_findings(finding_key),
    owner TEXT NOT NULL CHECK (length(trim(owner)) > 0),
    status TEXT NOT NULL CHECK (status = 'OPEN'),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (finding_key, owner)
);

-- Persistent local action freeze and immutable escalation facts. These tables
-- assume cooperative access to the SQLite file, not tamper-resistant storage.
CREATE TABLE IF NOT EXISTS recovery_freezes (
    op_id TEXT PRIMARY KEY REFERENCES reservations(op_id),
    created_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS freeze_no_replace BEFORE INSERT ON recovery_freezes
WHEN EXISTS(SELECT 1 FROM recovery_freezes WHERE op_id=NEW.op_id)
BEGIN SELECT RAISE(ABORT,'immutable freeze'); END;
CREATE TRIGGER IF NOT EXISTS freeze_no_update BEFORE UPDATE ON recovery_freezes BEGIN SELECT RAISE(ABORT,'immutable freeze'); END;
CREATE TRIGGER IF NOT EXISTS freeze_no_delete BEFORE DELETE ON recovery_freezes BEGIN SELECT RAISE(ABORT,'immutable freeze'); END;
CREATE TABLE IF NOT EXISTS escalation_events (
    event_id TEXT PRIMARY KEY,
    finding_key TEXT NOT NULL UNIQUE REFERENCES recovery_findings(finding_key),
    op_id TEXT NOT NULL REFERENCES reservations(op_id),
    attempt_id TEXT NOT NULL REFERENCES executions(attempt_id),
    attempt_no INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    reason TEXT NOT NULL,
    severity TEXT NOT NULL,
    evidence_state TEXT NOT NULL,
    evidence_digest TEXT,
    exposure_state TEXT NOT NULL,
    exposure_amount INTEGER NOT NULL,
    asset TEXT NOT NULL,
    required_action TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    owner_role TEXT NOT NULL CHECK(owner_role='Recovery and Escalation Controller')
);
CREATE TRIGGER IF NOT EXISTS escalation_no_replace BEFORE INSERT ON escalation_events
WHEN EXISTS(SELECT 1 FROM escalation_events WHERE event_id=NEW.event_id OR finding_key=NEW.finding_key)
BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;
CREATE TRIGGER IF NOT EXISTS escalation_no_update BEFORE UPDATE ON escalation_events BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;
CREATE TRIGGER IF NOT EXISTS escalation_no_delete BEFORE DELETE ON escalation_events BEGIN SELECT RAISE(ABORT,'immutable escalation'); END;
-- Durable routing-neutral request: no destination, human or deadline is assumed.
CREATE TABLE IF NOT EXISTS notification_requests (
    event_id TEXT PRIMARY KEY REFERENCES escalation_events(event_id),
    state TEXT NOT NULL CHECK(state='QUEUED'),
    created_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS notification_request_no_replace BEFORE INSERT ON notification_requests
WHEN EXISTS(SELECT 1 FROM notification_requests WHERE event_id=NEW.event_id)
BEGIN SELECT RAISE(ABORT,'immutable notification request'); END;
CREATE TRIGGER IF NOT EXISTS notification_request_no_update BEFORE UPDATE ON notification_requests BEGIN SELECT RAISE(ABORT,'immutable notification request'); END;
CREATE TRIGGER IF NOT EXISTS notification_request_no_delete BEFORE DELETE ON notification_requests BEGIN SELECT RAISE(ABORT,'immutable notification request'); END;
CREATE TABLE IF NOT EXISTS notification_configs (
    event_id TEXT PRIMARY KEY REFERENCES escalation_events(event_id),
    timeout INTEGER NOT NULL CHECK(timeout > 0),
    primary_target TEXT NOT NULL CHECK(length(trim(primary_target)) > 0),
    backup_target TEXT NOT NULL CHECK(length(trim(backup_target)) > 0),
    secondary_target TEXT NOT NULL CHECK(length(trim(secondary_target)) > 0),
    configured_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS notification_config_no_replace BEFORE INSERT ON notification_configs
WHEN EXISTS(SELECT 1 FROM notification_configs WHERE event_id=NEW.event_id)
BEGIN SELECT RAISE(ABORT,'immutable notification config'); END;
CREATE TRIGGER IF NOT EXISTS notification_config_no_update BEFORE UPDATE ON notification_configs BEGIN SELECT RAISE(ABORT,'immutable notification config'); END;
CREATE TRIGGER IF NOT EXISTS notification_config_no_delete BEFORE DELETE ON notification_configs BEGIN SELECT RAISE(ABORT,'immutable notification config'); END;
CREATE TABLE IF NOT EXISTS notification_lifecycle (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL REFERENCES escalation_events(event_id),
    generation INTEGER NOT NULL CHECK(generation >= 0),
    state TEXT NOT NULL CHECK(state IN ('PENDING','SENT','DELIVERED','ACKNOWLEDGED','UNACKNOWLEDGED','REASSIGNED')),
    target TEXT NOT NULL,
    at INTEGER NOT NULL,
    detail TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS notification_no_replace BEFORE INSERT ON notification_lifecycle
WHEN NEW.id != -1 AND EXISTS(SELECT 1 FROM notification_lifecycle WHERE id=NEW.id)
BEGIN SELECT RAISE(ABORT,'immutable notification lifecycle'); END;
CREATE TRIGGER IF NOT EXISTS notification_no_update BEFORE UPDATE ON notification_lifecycle BEGIN SELECT RAISE(ABORT,'immutable notification lifecycle'); END;
CREATE TRIGGER IF NOT EXISTS notification_no_delete BEFORE DELETE ON notification_lifecycle BEGIN SELECT RAISE(ABORT,'immutable notification lifecycle'); END;

CREATE TABLE IF NOT EXISTS cases (
    case_id         TEXT PRIMARY KEY,
    op_id           TEXT NOT NULL REFERENCES reservations(op_id),
    reason          TEXT NOT NULL,
    status          TEXT NOT NULL,
    resolver        TEXT
);

-- Append-only hash-chained journal (F25 fix: R01's event history was
-- incomplete; here every state-changing command must append exactly one
-- row in the same transaction as the state mutation).
CREATE TABLE IF NOT EXISTS journal (
    seq             INTEGER PRIMARY KEY,
    prev_digest     TEXT NOT NULL,
    event_digest    TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    command_digest  TEXT NOT NULL,
    ts              INTEGER NOT NULL DEFAULT 0
);
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Initialize a pristine store atomically; never backfill legacy metadata.

    Serializing the pristine check with schema and marker creation prevents two
    initializers from choosing different namespaces, or a crash leaving a
    partially initialized store that looks eligible for a new namespace.
    """
    if conn.in_transaction:
        raise ValueError('schema initialization requires no active transaction')
    # SQLite ignores this pragma inside a transaction; preserve init_schema's
    # foreign-key behavior for callers that did not use store.connect().
    conn.execute('PRAGMA foreign_keys = ON')
    conn.execute('BEGIN IMMEDIATE')
    try:
        pristine = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' LIMIT 1"
        ).fetchone() is None
        # executescript() implicitly commits; execute complete statements one
        # at a time instead, keeping DDL and metadata in the same transaction.
        statement = ''
        for line in SCHEMA.splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                conn.execute(statement)
                statement = ''
        if statement.strip():
            raise ValueError('incomplete schema statement')
        if pristine:
            conn.execute("INSERT INTO meta(key,value) VALUES ('recovery_outbox_protocol','2')")
            conn.execute("INSERT INTO meta(key,value) VALUES ('recovery_namespace_v1',?)",
                         (uuid.uuid4().hex,))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def last_journal_digest(conn: sqlite3.Connection) -> str:
    row = conn.execute(
        "SELECT event_digest FROM journal ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        from .canonical import GENESIS_DIGEST
        return GENESIS_DIGEST
    return row[0]


def next_seq(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT MAX(seq) FROM journal").fetchone()
    return 1 if row[0] is None else row[0] + 1
