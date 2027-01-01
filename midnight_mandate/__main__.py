"""CLI:  python -m midnight_mandate {demo|serve|verify} [--dir DATA_DIR]

demo   runs the whole lifecycle against a fresh data dir and prints each step
serve  starts the local web UI (http://127.0.0.1:8765)
verify re-checks journal, accounting and effects for an existing data dir
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile

from . import reconcile
from .app import MandateApp
from .engine import Rejected
from .execution import SimulatedCrash


def _acct(app, d_id):
    s = app.state()
    for x in s["scopes"]:
        if x["scope_type"] == "delegation" and x["scope_id"] == d_id:
            return f"A={x['A']} C={x['C']} R={x['R']} D={x['D']} O={x['O']} (cap {x['cap']})"
    return "no usage yet"


def demo(data_dir: str, fault: str | None) -> int:
    app = MandateApp(data_dir)
    step = lambda t: print(f"\n== {t}")
    try:
        step("1. create mandate: owner alice, agent-1, delegation cap 60, owner funded 100")
        m = app.create_mandate(owner="alice", agent="agent-1", cap_owner=100, cap_policy=100,
                               cap_delegation=60, max_tx=100, fund_owner=100)
        d_id = m["d_id"]
        print(f"   mandate {d_id}; {_acct(app, d_id)}")

        step("2. service commitment: vendor-1, price 20; authorize (reserve budget)")
        c = app.propose_service(d_id=d_id, provider="vendor-1", price=20)
        op = app.authorize(d_id=d_id, commitment_id=c["commitment_id"])["op_id"]
        print(f"   {op} authorized; {_acct(app, d_id)}")

        step("3. a second 50 request is refused: 20 + 50 > delegation cap 60")
        c2 = app.propose_service(d_id=d_id, provider="vendor-1", price=50)
        try:
            app.authorize(d_id=d_id, commitment_id=c2["commitment_id"])
        except Rejected as e:
            print(f"   refused: {e.code}")

        step(f"4. execute through the simulated adapter" + (f" with fault '{fault}'" if fault else ""))
        if fault:
            app.inject_fault(name=fault)
        r = app.execute(op_id=op)
        print(f"   attempt {r['attempt_id']} -> {r['status']}")
        if r["status"] == "UNKNOWN":
            print("   outcome unknown: reservation retained, so cancel and a second dispatch are refused")
            for what, fn in (("cancel", lambda: app.cancel(op_id=op)), ("re-execute", lambda: app.execute(op_id=op))):
                try:
                    fn()
                except Rejected as e:
                    print(f"   {what} refused: {e.code}")
            if fault == "timeout_before":
                print("   reconcile finds no knowledge: still UNKNOWN; fence proves no effect, then retry")
                print(f"   reconcile -> {app.reconcile(op_id=op)['status']}")
                print(f"   fence     -> {app.resolve_no_effect(op_id=op)['status']}")
                r = app.execute(op_id=op)
                print(f"   attempt {r['attempt_id']} -> {r['status']}")
            else:
                print(f"   reconcile -> {app.reconcile(op_id=op)['status']}")

        step("5. provisional receipt cannot settle; mine 2 blocks, reconcile to final")
        try:
            app.settle(op_id=op)
        except Rejected as e:
            print(f"   settle refused: {e.code}")
        app.mine(blocks=2)
        print(f"   reconcile -> {app.reconcile(op_id=op)['status']}")

        step("6. settle against the exact final receipt")
        app.settle(op_id=op)
        print(f"   {_acct(app, d_id)}")
        s = app.state()
        print(f"   rail balances: {s['adapter']['balances']}")
        print(f"   transfers on rail for {op}: {len([t for t in s['adapter']['transfers'] if t['state'] == 'INCLUDED'])}")

        step("7. journal")
        for e in s["journal"]:
            if e["type"] in ("INTENT_AUTHORIZED", "EXECUTION_PREPARED", "EXECUTION_DISPATCHED",
                             "EXECUTION_OBSERVED", "SETTLEMENT_ACCEPTED", "MANDATE_ISSUED"):
                print(f"   #{e['seq']:>2} {e['type']:<22} {e['digest'][:12]}  {json.dumps(e['payload'])[:70]}")

        step("8. independent verification")
        rep = reconcile.full_report(app.conn, app.adapter)
        for k in ("journal", "accounting", "effects"):
            print(f"   {k:<10} {'OK' if rep[k]['ok'] else 'FAIL ' + str(rep[k]['problems'])}")
        print(f"   journal head {rep['journal']['head']}")
        return 0 if rep["ok"] else 1
    except (Rejected, SimulatedCrash) as e:
        print(f"demo stopped unexpectedly: {e}")
        return 2
    finally:
        app.close()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="midnight_mandate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo")
    d.add_argument("--fault", choices=["drop_response", "timeout_before"])
    d.add_argument("--dir")
    s = sub.add_parser("serve")
    s.add_argument("--dir", default="./mandate-data")
    s.add_argument("--port", type=int, default=8765)
    v = sub.add_parser("verify")
    v.add_argument("--dir", default="./mandate-data")
    a = ap.parse_args(argv)
    if a.cmd == "demo":
        tmp = a.dir or tempfile.mkdtemp(prefix="mm-demo-")
        try:
            return demo(tmp, a.fault)
        finally:
            if not a.dir:
                shutil.rmtree(tmp, ignore_errors=True)
    if a.cmd == "serve":
        from .web import serve
        serve(a.dir, a.port)
        return 0
    app = MandateApp(a.dir)
    rep = reconcile.full_report(app.conn, app.adapter)
    print(json.dumps(rep, indent=2))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
