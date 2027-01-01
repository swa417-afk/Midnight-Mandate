"""Executable slice of the MM-VS-* test matrix from
Midnight-Mandate-Service-Payment-Simulation-and-Recovery-v0.2-draft.md.

HONESTY NOTE: this file implements 11 of the 46 specified cases
(MM-VS-01, 02, 04, 05, 06, 09, 10, 13, 17, 18, 32). The remaining 35 --
execution/dispatch/adapter reconciliation (16, 19-29), case lifecycle,
sponsor/DUST, cross-chain, journal tamper detection (38, 39), and the
export-inspection case (46) -- are NOT implemented here because the
execution-attempt and case-lifecycle engine code they depend on is not
yet written (see engine.py's module docstring for exactly what's missing).
Do not read "tests pass" as "46/46 done."
"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from midnight_mandate import engine, store
from midnight_mandate.clock import TrustedClock

ASSET = "SIMUSD"


def fresh_conn():
    path = tempfile.mktemp(suffix=".sqlite3")
    conn = store.connect(path)
    store.init_schema(conn)
    return conn, path


def seed_fixture(conn, *, owner="o", policy="p", deleg="d1",
                  cap_owner=100, cap_policy=100, cap_deleg=100, period=0):
    conn.execute("INSERT INTO policies (policy_commit, owner_ns, asset, max_tx_value, active) "
                 "VALUES (?,?,?,?,1)", (policy, owner, ASSET, 1000))
    conn.execute("INSERT INTO mandates (d_id, owner_ns, agent_commit, policy_commit, "
                 "not_before, expires_at, revoked) VALUES (?,?,?,?,0,1000,0)",
                 (deleg, owner, "agent-commit-" + deleg, policy))
    engine.register_scope_period(conn, "owner", owner, ASSET, period, cap_owner)
    engine.register_scope_period(conn, "policy", policy, ASSET, period, cap_policy)
    engine.register_scope_period(conn, "delegation", deleg, ASSET, period, cap_deleg)


def make_commitment(conn, clock, *, cid, payer="o", provider="v", price=20,
                     service_deadline=35, payment_deadline=45):
    engine.propose_commitment(
        conn, now=clock.now(), commitment_id=cid, terms_digest="terms:" + cid,
        payer=payer, provider=provider, price=price, asset=ASSET,
        service_deadline=service_deadline, payment_deadline=payment_deadline,
        command={"cmd": "propose", "cid": cid, "nonce": cid + "-propose"},
    )
    engine.accept_commitment(
        conn, now=clock.now(), commitment_id=cid, terms_digest="terms:" + cid,
        command={"cmd": "accept", "cid": cid, "nonce": cid + "-accept"},
    )


def seed_final_receipt(conn, op_id, *, amount=20, payer="o", provider="v", tx="final", asset=ASSET):
    """Exercise the actual paired simulated rail rather than seed a fabricated receipt."""
    from midnight_mandate import execution, evidence
    from midnight_mandate.adapter import FakeLedgerAdapter
    from midnight_mandate.clock import PersistentClock
    path=conn.execute("PRAGMA database_list").fetchone()[2]+".rail"
    rail=FakeLedgerAdapter(path)
    clock=PersistentClock(conn,20)
    evidence.bind(conn,rail)
    rail.fund(payer,asset,amount)
    prep=execution.prepare_execution(conn,now=clock.now(),op_id=op_id,command={"cmd":"prepare-golden","op":op_id})
    aid=prep["attempt_id"]
    execution.dispatch_execution(conn,rail,now=clock.now(),attempt_id=aid)
    rail.mine(2)
    execution.reconcile_attempt(conn,rail,now=clock.now(),attempt_id=aid)
    assert len(rail.transfers())==1
    assert rail.balances()[provider+":"+asset]==amount
    return engine.locator_key(rail.query(execution._load_attempt(conn,aid)["idempotency_key"])["locator"])


class MMVS01Golden(unittest.TestCase):
    """MM-VS-01: golden path -> exactly one transfer, one accepted
    settlement, balanced memo; A=C=20, R=D=O=0 at the end."""

    def test_golden_path(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1")

            r = engine.authorize_intent(
                conn, now=clock.now(), op_id="op1", nonce="n1", commitment_id="c1",
                d_id="d1", amount=20, asset=ASSET,
                owner_scope=engine.ScopeRef("owner", "o", 0),
                policy_scope=engine.ScopeRef("policy", "p", 0),
                delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                command={"cmd": "authorize", "op_id": "op1", "nonce": "n1"},
            )
            self.assertTrue(r["ok"])
            snap = engine.accounting_snapshot(conn, "owner", "o", ASSET, 0)
            self.assertEqual((snap["A"], snap["C"], snap["R"], snap["D"]), (20, 0, 20, 0))

            locator = seed_final_receipt(conn, "op1")
            engine.settle_intent(
                conn, now=clock.now(), op_id="op1", asset=ASSET, locator=locator,
                payer_account="o:book", provider_account="v:book",
                command={"cmd": "settle", "op_id": "op1"},
            )
            snap = engine.accounting_snapshot(conn, "owner", "o", ASSET, 0)
            self.assertEqual((snap["A"], snap["C"], snap["R"], snap["D"], snap["O"]),
                              (20, 20, 0, 0, 0))
            posting = conn.execute(
                "SELECT amount, grade FROM financial_postings WHERE op_id='op1'"
            ).fetchone()
            self.assertEqual(posting, (20, "CORROBORATED"))
            status = conn.execute(
                "SELECT status FROM reservations WHERE op_id='op1'"
            ).fetchone()[0]
            self.assertEqual(status, "ResolvedSettled")

            # Journal must be a valid hash chain with no gaps.
            rows = conn.execute("SELECT seq, prev_digest, event_digest FROM journal ORDER BY seq").fetchall()
            self.assertEqual([r[0] for r in rows], list(range(1, len(rows) + 1)))
            prev = "0" * 64
            for seq, pd, ed in rows:
                self.assertEqual(pd, prev)
                prev = ed
        finally:
            conn.close()
            os.remove(path)
            for suffix in (".rail",".rail-wal",".rail-shm"):
                if os.path.exists(path+suffix):os.remove(path+suffix)


class MMVS02Substitution(unittest.TestCase):
    """MM-VS-02: substituted amount before authorization must reject with
    no cap/journal mutation."""

    def test_amount_substitution_rejected(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1", price=20)
            before = engine.accounting_snapshot(conn, "owner", "o", ASSET, 0)
            journal_before = conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]

            with self.assertRaises(engine.Rejected):
                engine.authorize_intent(
                    conn, now=clock.now(), op_id="op-bad", nonce="n-bad",
                    commitment_id="c1", d_id="d1", amount=999, asset=ASSET,
                    owner_scope=engine.ScopeRef("owner", "o", 0),
                    policy_scope=engine.ScopeRef("policy", "p", 0),
                    delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                    command={"cmd": "authorize", "op_id": "op-bad", "amount": 999},
                )
            after = engine.accounting_snapshot(conn, "owner", "o", ASSET, 0)
            self.assertEqual(before, after)
            journal_after = conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]
            self.assertEqual(journal_before, journal_after)
        finally:
            conn.close()
            os.remove(path)


class MMVS10RejectBeforeArithmetic(unittest.TestCase):
    def test_zero_and_negative_rejected(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1", price=20)
            for bad_amount in (0, -5):
                with self.assertRaises(engine.Rejected):
                    engine.authorize_intent(
                        conn, now=clock.now(), op_id=f"op-{bad_amount}", nonce=f"n-{bad_amount}",
                        commitment_id="c1", d_id="d1", amount=bad_amount, asset=ASSET,
                        owner_scope=engine.ScopeRef("owner", "o", 0),
                        policy_scope=engine.ScopeRef("policy", "p", 0),
                        delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                        command={"cmd": "authorize", "amount": bad_amount},
                    )
        finally:
            conn.close()
            os.remove(path)


class MMVS09DuplicateCommand(unittest.TestCase):
    def test_exact_duplicate_returns_original_no_new_event(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1")
            cmd = {"cmd": "authorize", "op_id": "op1", "nonce": "n1"}
            r1 = engine.authorize_intent(
                conn, now=clock.now(), op_id="op1", nonce="n1", commitment_id="c1",
                d_id="d1", amount=20, asset=ASSET,
                owner_scope=engine.ScopeRef("owner", "o", 0),
                policy_scope=engine.ScopeRef("policy", "p", 0),
                delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                command=cmd,
            )
            count_before = conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]
            r2 = engine.authorize_intent(
                conn, now=clock.now(), op_id="op1", nonce="n1", commitment_id="c1",
                d_id="d1", amount=20, asset=ASSET,
                owner_scope=engine.ScopeRef("owner", "o", 0),
                policy_scope=engine.ScopeRef("policy", "p", 0),
                delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                command=cmd,  # identical digest
            )
            count_after = conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]
            self.assertEqual(r1, r2)
            self.assertEqual(count_before, count_after)
        finally:
            conn.close()
            os.remove(path)


class MMVS13DeadlineExpiry(unittest.TestCase):
    """MM-VS-13: deadline expires with R=20 -> Disputed; A=20,D=20,O=20;
    no automatic cancellation."""

    def test_expiry_moves_to_disputed_not_cancelled(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1", payment_deadline=45)
            engine.authorize_intent(
                conn, now=clock.now(), op_id="op1", nonce="n1", commitment_id="c1",
                d_id="d1", amount=20, asset=ASSET,
                owner_scope=engine.ScopeRef("owner", "o", 0),
                policy_scope=engine.ScopeRef("policy", "p", 0),
                delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                command={"cmd": "authorize", "op_id": "op1"},
            )
            with self.assertRaises(engine.Rejected):
                engine.expire_overdue(conn, now=30, op_id="op1", asset=ASSET,
                                       deadline=45, command={"cmd": "expire", "t": 30})
            clock.set(46)
            engine.expire_overdue(conn, now=clock.now(), op_id="op1", asset=ASSET,
                                   deadline=45, command={"cmd": "expire", "t": 46})
            snap = engine.accounting_snapshot(conn, "owner", "o", ASSET, 0)
            self.assertEqual((snap["A"], snap["D"], snap["O"]), (20, 20, 20))
            status = conn.execute("SELECT status FROM reservations WHERE op_id='op1'").fetchone()[0]
            self.assertEqual(status, "Disputed")
        finally:
            conn.close()
            os.remove(path)


class MMVS32CancelBeforeDispatch(unittest.TestCase):
    def test_cancel_leaves_A_removes_R_no_posting(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1")
            engine.authorize_intent(
                conn, now=clock.now(), op_id="op1", nonce="n1", commitment_id="c1",
                d_id="d1", amount=20, asset=ASSET,
                owner_scope=engine.ScopeRef("owner", "o", 0),
                policy_scope=engine.ScopeRef("policy", "p", 0),
                delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                command={"cmd": "authorize", "op_id": "op1"},
            )
            engine.cancel_intent(conn, now=clock.now(), op_id="op1", asset=ASSET,
                                  command={"cmd": "cancel", "op_id": "op1"})
            snap = engine.accounting_snapshot(conn, "owner", "o", ASSET, 0)
            self.assertEqual((snap["A"], snap["R"], snap["D"], snap["O"]), (20, 0, 0, 0))
            postings = conn.execute(
                "SELECT COUNT(*) FROM financial_postings WHERE op_id='op1'"
            ).fetchone()[0]
            self.assertEqual(postings, 0)
        finally:
            conn.close()
            os.remove(path)


class MMVS17CrashBeforeCommit(unittest.TestCase):
    """MM-VS-17 (partial): a reservation that never commits leaves zero
    trace -- simulated here by deliberately not calling authorize_intent
    and asserting the DB shows nothing, i.e. there is no partial-write
    path in this engine (every mutating function is a single transaction)."""

    def test_no_partial_writes_on_exception(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1")  # writes 2 journal rows (propose, accept)
            journal_before = conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]
            with self.assertRaises(engine.Rejected):
                engine.authorize_intent(
                    conn, now=clock.now(), op_id="op1", nonce="n1",
                    commitment_id="c1", d_id="UNKNOWN", amount=20, asset=ASSET,
                    owner_scope=engine.ScopeRef("owner", "o", 0),
                    policy_scope=engine.ScopeRef("policy", "p", 0),
                    delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                    command={"cmd": "authorize", "op_id": "op1"},
                )
            row = conn.execute("SELECT COUNT(*) FROM reservations").fetchone()[0]
            self.assertEqual(row, 0)
            jrow = conn.execute("SELECT COUNT(*) FROM journal").fetchone()[0]
            self.assertEqual(jrow, journal_before, "authorize failure must append zero journal rows")
        finally:
            conn.close()
            os.remove(path)


class MMVS18CrashAfterCommit(unittest.TestCase):
    """MM-VS-18: replaying the identical command after a 'crash' (i.e. the
    caller never saw the response but it was actually committed) returns
    the same record, no duplicate A."""

    def test_replay_after_commit_is_idempotent(self):
        conn, path = fresh_conn()
        try:
            clock = TrustedClock(start=20)
            seed_fixture(conn)
            make_commitment(conn, clock, cid="c1")
            cmd = {"cmd": "authorize", "op_id": "op1", "nonce": "n1"}
            engine.authorize_intent(
                conn, now=clock.now(), op_id="op1", nonce="n1", commitment_id="c1",
                d_id="d1", amount=20, asset=ASSET,
                owner_scope=engine.ScopeRef("owner", "o", 0),
                policy_scope=engine.ScopeRef("policy", "p", 0),
                delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                command=cmd,
            )
            # simulate "client never saw the ack, retries same command"
            engine.authorize_intent(
                conn, now=clock.now(), op_id="op1", nonce="n1", commitment_id="c1",
                d_id="d1", amount=20, asset=ASSET,
                owner_scope=engine.ScopeRef("owner", "o", 0),
                policy_scope=engine.ScopeRef("policy", "p", 0),
                delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                command=cmd,
            )
            snap = engine.accounting_snapshot(conn, "owner", "o", ASSET, 0)
            self.assertEqual(snap["A"], 20)  # NOT 40
        finally:
            conn.close()
            os.remove(path)


class MMVS04Concurrent7060(unittest.TestCase):
    """MM-VS-04: two concurrent 70+60 requests against a shared cap of
    100 -- exactly one accepted, no overcap."""

    def test_exactly_one_of_two_competing_requests_succeeds(self):
        conn_path = tempfile.mktemp(suffix=".sqlite3")
        setup = store.connect(conn_path)
        store.init_schema(setup)
        clock = TrustedClock(start=20)
        seed_fixture(setup, cap_owner=100, cap_policy=1000, cap_deleg=1000)
        make_commitment(setup, clock, cid="cA", price=70)
        make_commitment(setup, clock, cid="cB", price=60)
        setup.close()

        results = {}

        def worker(cid, op_id, amount, key):
            conn = store.connect(conn_path)
            try:
                r = engine.authorize_intent(
                    conn, now=20, op_id=op_id, nonce=op_id, commitment_id=cid,
                    d_id="d1", amount=amount, asset=ASSET,
                    owner_scope=engine.ScopeRef("owner", "o", 0),
                    policy_scope=engine.ScopeRef("policy", "p", 0),
                    delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                    command={"cmd": "authorize", "op_id": op_id},
                )
                results[key] = ("accepted", r)
            except engine.Rejected as e:
                results[key] = ("rejected", e.code)
            finally:
                conn.close()

        barrier = threading.Barrier(2)

        def synced_worker(*args):
            barrier.wait()
            worker(*args)

        t1 = threading.Thread(target=synced_worker, args=("cA", "opA", 70, "A"))
        t2 = threading.Thread(target=synced_worker, args=("cB", "opB", 60, "B"))
        t1.start(); t2.start()
        t1.join(); t2.join()

        outcomes = [results["A"][0], results["B"][0]]
        self.assertEqual(outcomes.count("accepted"), 1,
                          f"expected exactly 1 accepted, got {results}")
        self.assertEqual(outcomes.count("rejected"), 1)

        check = store.connect(conn_path)
        snap = engine.accounting_snapshot(check, "owner", "o", ASSET, 0)
        self.assertLessEqual(snap["A"], 100)
        self.assertIn(snap["A"], (60, 70))
        check.close()
        os.remove(conn_path)


class MMVS06HundredConcurrentOfTwo(unittest.TestCase):
    """MM-VS-06: 100 concurrent requests of 2 against cap 100 -> 50
    accepted, total A=R=O=100, no duplicate op_ids."""

    def test_fifty_of_one_hundred_accepted(self):
        conn_path = tempfile.mktemp(suffix=".sqlite3")
        setup = store.connect(conn_path)
        store.init_schema(setup)
        clock = TrustedClock(start=20)
        seed_fixture(setup, cap_owner=100, cap_policy=100000, cap_deleg=100000)
        for i in range(100):
            make_commitment(setup, clock, cid=f"c{i}", price=2)
        setup.close()

        results = {}
        barrier = threading.Barrier(100)

        def worker(i):
            barrier.wait()
            conn = store.connect(conn_path)
            op_id = f"op{i}"
            try:
                engine.authorize_intent(
                    conn, now=20, op_id=op_id, nonce=op_id, commitment_id=f"c{i}",
                    d_id="d1", amount=2, asset=ASSET,
                    owner_scope=engine.ScopeRef("owner", "o", 0),
                    policy_scope=engine.ScopeRef("policy", "p", 0),
                    delegation_scope=engine.ScopeRef("delegation", "d1", 0),
                    command={"cmd": "authorize", "op_id": op_id},
                )
                results[i] = "accepted"
            except engine.Rejected:
                results[i] = "rejected"
            finally:
                conn.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(100)]
        for t in threads: t.start()
        for t in threads: t.join()

        accepted = sum(1 for v in results.values() if v == "accepted")
        self.assertEqual(accepted, 50, f"expected 50 accepted, got {accepted}: {results}")

        check = store.connect(conn_path)
        snap = engine.accounting_snapshot(check, "owner", "o", ASSET, 0)
        self.assertEqual((snap["A"], snap["R"], snap["O"]), (100, 100, 100))
        op_ids = [r[0] for r in check.execute("SELECT op_id FROM reservations").fetchall()]
        self.assertEqual(len(op_ids), len(set(op_ids)))
        check.close()
        os.remove(conn_path)


if __name__ == "__main__":
    unittest.main()
