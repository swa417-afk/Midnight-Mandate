"""Independent verification. None of this code calls the engine's transition
functions: it re-derives expected state from immutable records and compares.

  verify_journal   - contiguous sequence, prev-digest linkage, and a recomputed
                     event digest per row (detects edited payloads/ts/type).
  rebuild_accounting - fold every reservation (its amount and terminal status)
                     into A/C/R/D per scope+period and compare with the stored
                     counters (detects tampered or divergent counters).
  check_effects    - cross-store: the adapter holds at most one live transfer per
                     operation, and settled principal equals adapter principal.
Hash chains prove consistency, not authenticity: compare `head` against a copy
preserved outside this database.
"""
from __future__ import annotations

import json

from .canonical import GENESIS_DIGEST, event_digest

_FOLD = {  # status -> (A, C, R, D)
    "AuthorizedReserved": (1, 0, 1, 0),
    "SettlementReported": (1, 0, 1, 0),
    "Disputed": (1, 0, 0, 1),
    "ResolvedSettled": (1, 1, 0, 0),
    "ResolvedCancelled": (1, 0, 0, 0),
}


def verify_journal(conn) -> dict:
    problems = []
    prev = GENESIS_DIGEST
    rows = conn.execute("SELECT seq, prev_digest, event_digest, event_type, payload_json, "
                        "command_digest, ts FROM journal ORDER BY seq").fetchall()
    for i, (seq, pd, ed, et, pj, cd, ts) in enumerate(rows, start=1):
        if seq != i:
            problems.append(f"sequence gap at row {i}: seq={seq}")
        if pd != prev:
            problems.append(f"seq {seq}: prev_digest does not link to previous event")
        recomputed = event_digest({"seq": str(seq), "prev_digest": pd, "event_type": et,
                                   "payload": json.loads(pj), "command_digest": cd, "ts": str(ts)})
        if recomputed != ed:
            problems.append(f"seq {seq}: event digest mismatch (row was modified)")
        prev = ed
    return {"ok": not problems, "events": len(rows), "head": prev, "problems": problems}


def rebuild_accounting(conn) -> dict:
    expected = {}
    for op_id, amount, asset, o, p, d, period, status in conn.execute(
            "SELECT op_id, amount, asset, owner_scope, policy_scope, delegation_scope, period, status "
            "FROM reservations"):
        f = _FOLD[status]
        for st, sid in (("owner", o), ("policy", p), ("delegation", d)):
            e = expected.setdefault((st, sid, asset, period), [0, 0, 0, 0])
            for i in range(4):
                e[i] += f[i] * amount
    problems = []
    seen = set()
    for st, sid, asset, period, cap, a, c, r, d in conn.execute(
            "SELECT scope_type, scope_id, asset, period, cap, a_val, c_val, r_val, d_val FROM accounting"):
        key = (st, sid, asset, period)
        seen.add(key)
        exp = expected.get(key, [0, 0, 0, 0])
        if [a, c, r, d] != exp:
            problems.append(f"{st}:{sid}:{asset}:{period} stored A/C/R/D={[a, c, r, d]} rebuilt={exp}")
        if not (0 <= c + r + d <= a):
            problems.append(f"{st}:{sid}:{period} violates 0 <= C+R+D <= A")
        if a > cap:
            problems.append(f"{st}:{sid}:{period} gross authorization A={a} exceeds cap {cap}")
        if c + r + d > cap:
            problems.append(f"{st}:{sid}:{period} C+R+D exceeds cap {cap}")
    for key in expected:
        if key not in seen:
            problems.append(f"reservation history references missing scope row {key}")
    return {"ok": not problems, "scopes": len(seen), "problems": problems}


def check_effects(conn, adapter) -> dict:
    problems = []
    live = {}
    for t in adapter.transfers():
        if t["state"] == "INCLUDED":
            live.setdefault(t["op_ref"], []).append(t)
    for op_id, ts in live.items():
        if len(ts) > 1:
            problems.append(f"{op_id}: {len(ts)} live adapter transfers (duplicate execution)")
    for op_id, amount, status in conn.execute("SELECT op_id, amount, status FROM reservations"):
        ts = live.get(op_id, [])
        if status == "ResolvedSettled":
            if len(ts) != 1 or ts[0]["amount"] != amount:
                problems.append(f"{op_id}: settled {amount} but adapter shows {[t['amount'] for t in ts]}")
        if status == "ResolvedCancelled" and ts:
            problems.append(f"{op_id}: cancelled but adapter has a live transfer")
    postings = conn.execute("SELECT COUNT(*) FROM financial_postings").fetchone()[0]
    settled = conn.execute("SELECT COUNT(*) FROM reservations WHERE status='ResolvedSettled'").fetchone()[0]
    if postings != settled:
        problems.append(f"{postings} postings vs {settled} settled reservations")
    return {"ok": not problems, "problems": problems}


def full_report(conn, adapter=None) -> dict:
    rep = {"journal": verify_journal(conn), "accounting": rebuild_accounting(conn)}
    if adapter is not None:
        rep["effects"] = check_effects(conn, adapter)
    rep["ok"] = all(v["ok"] for v in rep.values() if isinstance(v, dict))
    return rep
