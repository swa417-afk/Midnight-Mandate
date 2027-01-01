"""Fake persistent ledger adapter with controllable faults.

This is a SIMULATED rail, not Midnight or Cardano. It lives in its own SQLite
file, separate from the coordinator store, so crash boundaries between the two
are real: every call opens its own connection and commits independently.

Properties the coordinator relies on (and the tests exercise):
  * submit() is idempotent per idempotency key: same key + same request digest
    returns the original transfer; same key + different request is rejected.
  * fence(key) is atomic fence-or-reveal: if a transfer exists it is returned,
    otherwise a tombstone is written so the key can NEVER execute later. That
    tombstone is what makes "no effect" authoritative (a timeout is not).
  * finality is computed from chain height (FINALITY_DEPTH blocks).
  * reorg() can orphan a provisional transfer (balances revert).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import secrets
import os
import hmac

CHAIN_INSTANCE = "sim-chain"
ADAPTER_ID = "fake-ledger"
ADAPTER_VERSION = "0.1"
FINALITY_RULE = "depth-2"
FINALITY_DEPTH = 2


class AdapterTimeout(Exception):
    """Coordinator got no usable response. Outcome is UNKNOWN, not failure."""


class AdapterRejected(Exception):
    """Adapter definitively refused with no effect (key is fenced)."""


class AdapterConflict(Exception):
    """Same idempotency key re-sent with a different request."""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    name TEXT NOT NULL, asset TEXT NOT NULL, balance INTEGER NOT NULL CHECK (balance >= 0),
    PRIMARY KEY (name, asset));
CREATE TABLE IF NOT EXISTS transfers (
    idempotency_key TEXT PRIMARY KEY, request_digest TEXT NOT NULL, op_ref TEXT NOT NULL,
    src TEXT NOT NULL, dst TEXT NOT NULL, amount INTEGER NOT NULL CHECK (amount > 0),
    asset TEXT NOT NULL, fee INTEGER NOT NULL DEFAULT 0, tx_id TEXT NOT NULL UNIQUE,
    output_index INTEGER NOT NULL DEFAULT 0, block_height INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('INCLUDED','ORPHANED')));
CREATE TABLE IF NOT EXISTS fences (idempotency_key TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS rail_identity (id INTEGER PRIMARY KEY CHECK(id=1), store_id TEXT NOT NULL, mac_key TEXT NOT NULL, coordinator TEXT);
CREATE TABLE IF NOT EXISTS fence_bindings (idempotency_key TEXT PRIMARY KEY, request_digest TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS chain (id INTEGER PRIMARY KEY CHECK (id = 1), height INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS fault (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT);
INSERT OR IGNORE INTO chain (id, height) VALUES (1, 0);
INSERT OR IGNORE INTO fault (id, name) VALUES (1, NULL);
"""

FAULTS = ("drop_response", "timeout_before")


def request_digest(request: dict) -> str:
    return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class FakeLedgerAdapter:
    adapter_id = ADAPTER_ID
    adapter_version = ADAPTER_VERSION
    dedup_guaranteed = True

    def __init__(self, path: str):
        self.path = path
        c = self._conn()
        c.executescript(_SCHEMA)
        c.execute("INSERT OR IGNORE INTO rail_identity VALUES(1,?,?,NULL)",(secrets.token_hex(16),secrets.token_hex(32)))
        c.close()
    def identity(self):
        c=self._conn()
        try:return c.execute("SELECT store_id,mac_key,coordinator FROM rail_identity WHERE id=1").fetchone()
        finally:c.close()
    def bind(self, coordinator):
        path=os.path.abspath(coordinator)
        c=self._conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            current=c.execute("SELECT coordinator FROM rail_identity WHERE id=1").fetchone()[0]
            if current is not None and os.path.normcase(current)!=os.path.normcase(path):
                raise AdapterConflict("rail already paired")
            c.execute("UPDATE rail_identity SET coordinator=? WHERE id=1",(path,))
            c.commit()
        finally:c.close()
    def _attest(self,record):
        sid,key,_=self.identity()
        core={**record,"store_id":sid}
        return {**core,"mac":hmac.new(bytes.fromhex(key),json.dumps(core,sort_keys=True,separators=(",",":")).encode(),hashlib.sha256).hexdigest()}
    def _fenced_record(self,key):
        c=self._conn()
        try:
            row=c.execute("SELECT request_digest FROM fence_bindings WHERE idempotency_key=?",(key,)).fetchone()
        finally:c.close()
        if row is None:return None
        return self._attest({"kind":"FENCED","idempotency_key":key,"request_digest":row[0],"adapter_id":ADAPTER_ID,"adapter_version":ADAPTER_VERSION})


    def _conn(self):
        c = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        c.execute("PRAGMA journal_mode = WAL;")
        return c

    # ---- test / demo controls -------------------------------------------
    def fund(self, name: str, asset: str, amount: int) -> None:
        c = self._conn()
        c.execute("INSERT INTO accounts (name, asset, balance) VALUES (?,?,?) "
                  "ON CONFLICT(name, asset) DO UPDATE SET balance = balance + excluded.balance",
                  (name, asset, amount))
        c.close()

    def inject_fault(self, name):
        if name is not None and name not in FAULTS:
            raise ValueError(f"unknown fault {name}")
        c = self._conn()
        c.execute("UPDATE fault SET name=? WHERE id=1", (name,))
        c.close()

    def pending_fault(self):
        c = self._conn()
        n = c.execute("SELECT name FROM fault WHERE id=1").fetchone()[0]
        c.close()
        return n

    def mine(self, blocks: int = 1) -> int:
        c = self._conn()
        c.execute("UPDATE chain SET height = height + ? WHERE id=1", (blocks,))
        h = c.execute("SELECT height FROM chain").fetchone()[0]
        c.close()
        return h

    def reorg(self, key: str) -> bool:
        """Orphan a still-provisional transfer and revert its balances."""
        c = self._conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            h = c.execute("SELECT height FROM chain").fetchone()[0]
            t = c.execute("SELECT src, dst, amount, asset, block_height, state FROM transfers "
                          "WHERE idempotency_key=?", (key,)).fetchone()
            if t is None or t[5] != "INCLUDED" or h - t[4] >= FINALITY_DEPTH:
                c.execute("ROLLBACK")
                return False
            src, dst, amount, asset = t[0], t[1], t[2], t[3]
            c.execute("UPDATE accounts SET balance = balance + ? WHERE name=? AND asset=?", (amount, src, asset))
            c.execute("UPDATE accounts SET balance = balance - ? WHERE name=? AND asset=?", (amount, dst, asset))
            c.execute("UPDATE transfers SET state='ORPHANED' WHERE idempotency_key=?", (key,))
            c.execute("COMMIT")
            return True
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    # ---- protocol surface the coordinator uses ---------------------------
    def submit(self, key: str, request: dict) -> dict:
        _,_,path=self.identity()
        if path is None:
            return self._submit_unqualified_fixture(key,request)
        # Shared-host simulation fence: coordinator write lock serializes revoke,
        # cancellation and native-effect commit. Not a distributed-chain proof.
        if not os.path.isfile(path):raise AdapterConflict("coordinator store missing")
        c=sqlite3.connect(path,timeout=30,isolation_level=None)
        try:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("""SELECT e.request_digest,e.status,r.status,m.revoked,m.not_before,m.expires_at,c.payment_deadline
                FROM executions e JOIN reservations r ON e.op_id=r.op_id
                JOIN mandates m ON r.d_id=m.d_id JOIN commitments c ON r.commitment_id=c.commitment_id
                WHERE e.idempotency_key=?""",(key,)).fetchone()
            if row is None or row[0]!=request_digest(request):
                raise AdapterConflict("unbound request")
            if c.execute("SELECT 1 FROM recovery_freezes f JOIN executions e ON e.op_id=f.op_id WHERE e.idempotency_key=?", (key,)).fetchone():
                raise AdapterRejected("recovery frozen")
            # Existing result may be returned without a new effect, even after revoke.
            prior=self.query(key)
            if prior is not None and prior["kind"]=="TRANSFER":
                return prior
            if row[1]!="DISPATCHING" or row[2]!="AuthorizedReserved" or row[3]:
                # Rejection is not by itself a no-effect proof.
                raise AdapterRejected("rail-side authority fence")
            from .clock import PersistentClock
            now=PersistentClock(c).now()
            if not row[4]<=now<min(row[5],row[6]):
                raise AdapterRejected("rail-side deadline fence")
            return self._submit_unqualified_fixture(key,request)
        finally:
            if c.in_transaction:c.rollback()
            c.close()
    def _submit_unqualified_fixture(self, key: str, request: dict) -> dict:
        digest = request_digest(request)
        c = self._conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            fault = c.execute("SELECT name FROM fault WHERE id=1").fetchone()[0]
            if fault is not None:
                c.execute("UPDATE fault SET name=NULL WHERE id=1")
            if fault == "timeout_before":
                c.execute("COMMIT")
                raise AdapterTimeout("request lost before reaching the ledger")
            if c.execute("SELECT 1 FROM fences WHERE idempotency_key=?", (key,)).fetchone():
                c.execute("ROLLBACK")
                raise AdapterRejected("key is fenced: no effect")
            row = c.execute("SELECT request_digest FROM transfers WHERE idempotency_key=?", (key,)).fetchone()
            if row is not None:
                c.execute("COMMIT")
                if row[0] != digest:
                    raise AdapterConflict(key)
                rec = self._record(key)
            else:
                bal = c.execute("SELECT balance FROM accounts WHERE name=? AND asset=?",
                                (request["from"], request["asset"])).fetchone()
                if bal is None or bal[0] < request["amount"]:
                    c.execute("INSERT INTO fences (idempotency_key) VALUES (?)", (key,))
                    c.execute("INSERT INTO fence_bindings VALUES (?,?)",(key,digest))
                    c.execute("COMMIT")
                    raise AdapterRejected("insufficient funds: no effect")
                h = c.execute("SELECT height FROM chain").fetchone()[0] + 1
                c.execute("UPDATE chain SET height=? WHERE id=1", (h,))
                c.execute("UPDATE accounts SET balance = balance - ? WHERE name=? AND asset=?",
                          (request["amount"], request["from"], request["asset"]))
                c.execute("INSERT INTO accounts (name, asset, balance) VALUES (?,?,?) "
                          "ON CONFLICT(name, asset) DO UPDATE SET balance = balance + excluded.balance",
                          (request["to"], request["asset"], request["amount"]))
                tx = "tx-" + hashlib.sha256(key.encode()).hexdigest()[:16]
                c.execute("INSERT INTO transfers (idempotency_key, request_digest, op_ref, src, dst, amount, "
                          "asset, fee, tx_id, output_index, block_height, state) "
                          "VALUES (?,?,?,?,?,?,?,0,?,0,?,'INCLUDED')",
                          (key, digest, request["op_id"], request["from"], request["to"],
                           request["amount"], request["asset"], tx, h))
                c.execute("COMMIT")
                rec = self._record(key)
            if fault == "drop_response":
                raise AdapterTimeout("response dropped after the ledger applied the transfer")
            return rec
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    def _record(self, key: str):
        c = self._conn()
        try:
            h = c.execute("SELECT height FROM chain").fetchone()[0]
            t = c.execute("SELECT src, dst, amount, asset, fee, tx_id, output_index, block_height, state, "
                          "op_ref,request_digest FROM transfers WHERE idempotency_key=?", (key,)).fetchone()
        finally:
            c.close()
        if t is None:
            return None
        src, dst, amount, asset, fee, tx_id, out_idx, bh, state, op_ref, digest = t
        if state == "ORPHANED":
            return self._attest({"kind":"ORPHANED","idempotency_key":key,"request_digest":digest,"adapter_id":ADAPTER_ID,"adapter_version":ADAPTER_VERSION})
        final = (h - bh) >= FINALITY_DEPTH
        return self._attest({
            "kind": "TRANSFER", "idempotency_key": key, "request_digest":digest, "adapter_id": ADAPTER_ID,
            "adapter_version": ADAPTER_VERSION, "from": src, "to": dst, "principal": amount,
            "asset": asset, "fee": fee, "op_ref": op_ref,
            "locator": {"chain_instance": CHAIN_INSTANCE, "transaction_id": tx_id,
                        "output_index": out_idx},
            "block_height": bh, "finality_rule_id": FINALITY_RULE,
            "finality_status": "ADAPTER_FINAL" if final else "PROVISIONAL",
        })

    def query(self, key: str):
        """Return the transfer record, a FENCED marker, or None (= no knowledge,
        which is NOT proof of no effect)."""
        rec = self._record(key)
        if rec is not None:
            return rec
        c = self._conn()
        fenced = c.execute("SELECT 1 FROM fences WHERE idempotency_key=?", (key,)).fetchone()
        c.close()
        return self._fenced_record(key) if fenced else None

    def fence(self, key: str, digest=None, *, coordinator=None):
        """Fence-or-reveal, serialized with local coordinator recovery freezes."""
        _, _, path = self.identity()
        if path is None:
            return self._fence_fixture(key, digest)
        if not os.path.isfile(path):
            raise AdapterConflict("coordinator store missing")
        borrowed = coordinator is not None
        coordinator = coordinator if borrowed else sqlite3.connect(path, timeout=30, isolation_level=None)
        try:
            if borrowed:
                dbpath = coordinator.execute("PRAGMA database_list").fetchone()[2]
                if not coordinator.in_transaction or os.path.realpath(dbpath) != os.path.realpath(path):
                    raise AdapterConflict("wrong coordinator transaction")
            else:
                coordinator.execute("BEGIN IMMEDIATE")
            row = coordinator.execute("SELECT e.op_id,e.request_digest FROM executions e WHERE e.idempotency_key=?", (key,)).fetchone()
            if row is None or row[1] != digest:
                raise AdapterConflict("unbound fence request")
            if coordinator.execute("SELECT 1 FROM recovery_freezes WHERE op_id=?", (row[0],)).fetchone():
                raise AdapterRejected("recovery frozen")
            return self._fence_fixture(key, digest)
        finally:
            if not borrowed:
                if coordinator.in_transaction:
                    coordinator.rollback()
                coordinator.close()

    def _fence_fixture(self, key: str, digest=None):
        c = self._conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            exists = c.execute("SELECT 1 FROM transfers WHERE idempotency_key=?", (key,)).fetchone()
            if not exists:
                if digest is None:raise AdapterConflict("request digest required for fence")
                previous=c.execute("SELECT request_digest FROM fence_bindings WHERE idempotency_key=?",(key,)).fetchone()
                if previous and previous[0]!=digest:raise AdapterConflict("fence request conflict")
                c.execute("INSERT OR IGNORE INTO fences (idempotency_key) VALUES (?)", (key,))
                c.execute("INSERT OR IGNORE INTO fence_bindings VALUES (?,?)",(key,digest))
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()
        return self.query(key)

    # ---- inspection --------------------------------------------------------
    def balances(self) -> dict:
        c = self._conn()
        rows = c.execute("SELECT name, asset, balance FROM accounts ORDER BY name, asset").fetchall()
        c.close()
        return {f"{n}:{a}": b for n, a, b in rows}

    def transfers(self) -> list:
        c = self._conn()
        rows = c.execute("SELECT idempotency_key, op_ref, src, dst, amount, asset, tx_id, "
                         "block_height, state FROM transfers ORDER BY block_height").fetchall()
        h = c.execute("SELECT height FROM chain").fetchone()[0]
        c.close()
        return [{"key": k, "op_ref": o, "from": s, "to": d, "amount": a, "asset": x, "tx_id": t,
                 "block_height": b, "state": st,
                 "finality": "ADAPTER_FINAL" if st == "INCLUDED" and h - b >= FINALITY_DEPTH else
                             ("PROVISIONAL" if st == "INCLUDED" else "ORPHANED")}
                for k, o, s, d, a, x, t, b, st in rows]

    def height(self) -> int:
        c = self._conn()
        h = c.execute("SELECT height FROM chain").fetchone()[0]
        c.close()
        return h
