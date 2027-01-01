"""F03-F05 adversarial regressions: all calls target trusted transition APIs."""
import copy,json,tempfile,unittest
from midnight_mandate.app import MandateApp
from midnight_mandate import execution,engine
from midnight_mandate.adapter import AdapterConflict, FakeLedgerAdapter
from midnight_mandate.errors import Rejected

class EvidenceBoundary(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app=MandateApp(self.tmp.name)
        self.addCleanup(self.app.close)
        self.d=self.app.create_mandate(owner="o",agent="a",fund_owner=100)["d_id"]
        cid=self.app.propose_service(d_id=self.d,provider="v",price=20)["commitment_id"]
        self.op=self.app.authorize(d_id=self.d,commitment_id=cid)["op_id"]
    def start(self,fault=None):
        if fault:self.app.adapter.inject_fault(fault)
        self.app.execute(op_id=self.op)
        return self.app.latest_attempt(self.op)
    def attempt(self):
        return execution._load_attempt(self.app.conn,self.app.latest_attempt(self.op))
    def snapshot(self):
        c=self.app.conn
        return {t:c.execute("SELECT * FROM "+t+" ORDER BY 1").fetchall() for t in ("journal","commands","accounting","executions","reservations","financial_postings")}
    def observe(self,aid,outcome,record):
        return execution.record_observation(self.app.conn,now=self.app.clock.now(),attempt_id=aid,outcome=outcome,receipt=record,command={"cmd":"attack","aid":aid,"outcome":outcome,"record":record})
    def test_F03_fabricated_final(self):
        aid=self.start("timeout_before")
        a=self.attempt();r={"kind":"TRANSFER","idempotency_key":a["idempotency_key"],"request_digest":a["request_digest"],"finality_status":"ADAPTER_FINAL","op_ref":self.op,"principal":20,"asset":"SIMUSD","from":"o","to":"v","locator":{"chain_instance":"sim-chain","transaction_id":"fake","output_index":0}}
        before=self.snapshot()
        with self.assertRaises(Rejected):self.observe(aid,"OBSERVED_FINAL",r)
        self.assertEqual(before,self.snapshot())
        with self.assertRaises(Rejected):self.app.settle(op_id=self.op)
        self.assertEqual(self.app.adapter.transfers(),[])
    def test_F04_false_no_effect_after_lost_ack(self):
        aid=self.start("drop_response")
        before=self.snapshot()
        with self.assertRaises(Rejected):self.observe(aid,"FAILED_NO_EFFECT",None)
        self.assertEqual(before,self.snapshot())
        with self.assertRaises(Rejected):self.app.execute(op_id=self.op)
        with self.assertRaises(Rejected):self.app.cancel(op_id=self.op)
        self.assertEqual(len(self.app.adapter.transfers()),1)
        self.app.resolve_no_effect(op_id=self.op)
        self.assertNotEqual(self.attempt()["status"],"FAILED_NO_EFFECT")
    def test_F04_forged_but_mac_valid_no_effect(self):
        aid=self.start("drop_response")
        a=self.attempt()
        # Model attacker who can construct a syntactically valid MAC but cannot
        # change independently queried rail state. Not a compromised coordinator.
        record=self.app.adapter._attest({"kind":"FENCED","idempotency_key":a["idempotency_key"],"request_digest":a["request_digest"],"adapter_id":"fake-ledger","adapter_version":"0.1"})
        before=self.snapshot()
        with self.assertRaises(Rejected) as e:self.observe(aid,"FAILED_NO_EFFECT",record)
        self.assertEqual(e.exception.code,"STALE_OR_UNCORROBORATED_EVIDENCE")
        self.assertEqual(before,self.snapshot())
    def test_F05_revoke_after_marker(self):
        submit=self.app.adapter.submit
        def delayed(key,req):
            self.app.revoke(d_id=self.d)
            return submit(key,req)
        self.app.adapter.submit=delayed
        result=self.app.execute(op_id=self.op)
        self.assertEqual(result["status"],"UNKNOWN")
        self.assertEqual(self.app.adapter.transfers(),[])
        self.assertTrue(self.app.state()["mandates"][0]["revoked"])
        with self.assertRaises(Rejected) as ctx:
            self.app.cancel(op_id=self.op)
        self.assertEqual(ctx.exception.code,"POSSIBLE_EFFECT")
        self.assertEqual(self.app.resolve_no_effect(op_id=self.op)["status"],"FAILED_NO_EFFECT")
        self.app.cancel(op_id=self.op)
        for row in self.app.state()["scopes"]:
            self.assertEqual((row["A"],row["C"],row["R"]),(20,0,0))
    def test_bound_rail_rejects_unregistered_key(self):
        req={"op_id":self.op,"from":"o","to":"v","amount":20,"asset":"SIMUSD"}
        with self.assertRaises(AdapterConflict):self.app.adapter.submit("rogue",req)
        self.assertEqual(self.app.adapter.transfers(),[])
    def test_tombstone_survives_reopen_and_allows_one_retry(self):
        self.start("timeout_before")
        old=self.attempt()
        self.app.resolve_no_effect(op_id=self.op)
        self.assertEqual(self.attempt()["status"],"FAILED_NO_EFFECT")
        rail=FakeLedgerAdapter(self.app.adapter.path)
        self.assertEqual(rail.query(old["idempotency_key"])["kind"],"FENCED")
        self.app.execute(op_id=self.op)
        with self.assertRaises(Exception) as e:rail.submit(old["idempotency_key"],json.loads(old["request_json"]))
        self.assertIn("fence",str(e.exception).lower())
        self.assertEqual(len(rail.transfers()),1)
    def test_stored_final_receipt_mac_tamper(self):
        aid=self.start()
        self.app.mine(blocks=2);self.app.reconcile(op_id=self.op)
        a=self.attempt();r=json.loads(a["receipt_json"]);r["mac"]="0"*64
        self.app.conn.execute("UPDATE executions SET receipt_json=? WHERE attempt_id=?",(json.dumps(r),aid))
        before=self.snapshot()
        with self.assertRaises(Rejected):self.app.settle(op_id=self.op)
        self.assertEqual(before,self.snapshot())
