"""Idempotent admission at existing SIP reservation boundary, not dispatch authorization."""
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from cryptography.hazmat.primitives.asymmetric import mldsa
from experiments.reference import Engine,Refused
from experiments.continuity import AuthenticatedSIP,encode,key_id,policy_digest,verify_historical

class Admission(unittest.TestCase):
    def fixture(self,suite):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        path=Path(tmp.name)/"db"
        engine=Engine(path);engine.init();engine.setup()
        root=mldsa.MLDSA65PrivateKey.generate()
        key=getattr(mldsa,f"MLDSA{suite}PrivateKey").generate()
        raw=root.public_key().public_bytes_raw()
        sip=AuthenticatedSIP(path,"test","o",raw,lambda:5,lambda now:0);sip.install()
        snap=sip.policy_snapshot("p","d1");digest=policy_digest(snap)
        cert=dict(kind="credential",version=2,policy_snapshot=snap,policy_digest=digest,deployment="test",owner="o",root_key_id=key_id(65,raw),policy="p",delegation="d1",policy_version=1,epoch=1,suite=suite,public_key=key.public_key().public_bytes_raw().hex(),previous_key_id="",not_before=0,expires=100,nonce="c1")
        sip.transition(cert,root.sign(encode(cert)),key.sign(encode(cert)))
        cmd=dict(kind="intent",version=2,policy_digest=digest,deployment="test",owner="o",policy="p",delegation="d1",policy_version=1,epoch=1,suite=suite,operation="op",nonce="n",asset="USDM",amount=30,period=0,deadline=30,destination="recipient",min_receive=30,max_fee=0)
        return path,engine,sip,root,key,cert,cmd
    def state(self,path):
        with sqlite3.connect(path) as db:
            return {t:db.execute("SELECT * FROM "+t+" ORDER BY 1").fetchall() for t in ("scope","period","intent","event","sip_receipts","sip_credentials")}
    def suite(self,suite):
        path,e,s,root,key,cert,cmd=self.fixture(suite)
        sig=key.sign(encode(cmd))
        barrier=Barrier(8)
        def submit(_):
            barrier.wait(timeout=5)
            return s.admit(cmd,sig)
        with ThreadPoolExecutor(8) as pool:results=list(pool.map(submit,range(8)))
        self.assertCountEqual([r.status for r in results],["admitted"]+7*["duplicate"])
        receipt=next(r.receipt for r in results if r.status=="admitted")
        self.assertIsNotNone(receipt)
        self.assertTrue(all(r.receipt is None for r in results if r.status=="duplicate"))
        snapshot=self.state(path)
        self.assertEqual(len(snapshot["intent"]),1);self.assertEqual(len(snapshot["sip_receipts"]),1)
        self.assertEqual({r[-1] for r in snapshot["scope"] if r[0] in ("o","p","d1")},{30})
        self.assertEqual(len([r for r in snapshot["event"] if r[1]=="auth"]),1)
        self.assertEqual(verify_historical(receipt,hashlib.sha256(receipt).hexdigest(),deployment="test",owner="o",owner_public_key=root.public_key().public_bytes_raw()),cmd)
        # Authentic re-signing of identical body, not same-signature replay only.
        self.assertEqual(s.admit(cmd,key.sign(encode(cmd))).status,"duplicate")
        self.assertEqual(self.state(path),snapshot)
        child="import sys,json; from experiments.continuity import AuthenticatedSIP; s=AuthenticatedSIP(sys.argv[1],'test','o',bytes.fromhex(sys.argv[2]),lambda:5,lambda now:0); r=s.admit(json.loads(sys.argv[3]),bytes.fromhex(sys.argv[4])); print(r.status, r.receipt is None)"
        result=subprocess.check_output([sys.executable,"-B","-c",child,str(path),root.public_key().public_bytes_raw().hex(),json.dumps(cmd),sig.hex()],cwd=Path(__file__).resolve().parents[1],text=True)
        self.assertEqual(result.strip(),"duplicate True")
        conflict={**cmd,"amount":31,"min_receive":31}
        outcome=s.admit(conflict,key.sign(encode(conflict)))
        self.assertEqual(outcome.status,"conflict");self.assertIsNone(outcome.receipt)
        replay={**cmd,"operation":"other"}
        outcome=s.admit(replay,key.sign(encode(replay)))
        self.assertEqual(outcome.status,"replay");self.assertIsNone(outcome.receipt)
        with self.assertRaises(Refused):s.authorize(cmd,sig)
        self.assertEqual(self.state(path),snapshot)
        # No duplicate acknowledgment from an unauthorized or expired request.
        with self.assertRaises(Refused):s.admit(cmd,root.sign(encode(cmd)))
        s.clock=lambda:30
        with self.assertRaises(Refused):s.admit(cmd,sig)
        s.clock=lambda:5
        new=getattr(mldsa,f"MLDSA{suite}PrivateKey").generate()
        newcert={**cert,"epoch":2,"nonce":"c2","public_key":new.public_key().public_bytes_raw().hex(),"previous_key_id":key_id(suite,key.public_key().public_bytes_raw())}
        s.transition(newcert,root.sign(encode(newcert)),new.sign(encode(newcert)),key.sign(encode(newcert)))
        with self.assertRaises(Refused):s.admit(cmd,sig)
        changed={**cmd,"epoch":2}
        self.assertEqual(s.admit(changed,new.sign(encode(changed))).status,"conflict")
        changed["operation"]="op2"
        self.assertEqual(s.admit(changed,new.sign(encode(changed))).status,"replay")
        changed["nonce"]="n2"
        self.assertEqual(s.admit(changed,new.sign(encode(changed))).status,"admitted")
        self.assertEqual(s.receipt("op"),receipt)
        self.assertEqual(len(self.state(path)["intent"]),2);e.invariants()
    def test_44(self):self.suite(44)
    def test_65(self):self.suite(65)
    def test_87(self):self.suite(87)
    def test_unsigned_legacy_reservation_never_becomes_duplicate(self):
        path,e,s,root,key,cert,cmd=self.fixture(44)
        e.auth("op","legacy","d1",30,deadline=30)
        before=self.state(path)
        r=s.admit(cmd,key.sign(encode(cmd)))
        self.assertEqual(r.status,"conflict");self.assertIsNone(r.receipt)
        self.assertEqual(before,self.state(path))
    def test_missing_or_corrupt_original_receipt_cannot_issue_authority(self):
        path,e,s,root,key,cert,cmd=self.fixture(44)
        s.admit(cmd,key.sign(encode(cmd)))
        with sqlite3.connect(path) as db:db.execute("UPDATE sip_receipts SET receipt=? WHERE operation='op'",(b'{}',))
        before=self.state(path)
        with self.assertRaises(Refused):s.admit(cmd,key.sign(encode(cmd)))
        self.assertEqual(before,self.state(path))
    def test_frozen_duplicate_rejected(self):
        path,e,s,root,key,cert,cmd=self.fixture(44)
        s.admit(cmd,key.sign(encode(cmd)));e.freeze("o","o")
        before=self.state(path)
        with self.assertRaises(Refused):s.admit(cmd,key.sign(encode(cmd)))
        self.assertEqual(before,self.state(path))
    def test_receipt_insert_failure_rolls_back_even_in_idempotent_mode(self):
        path,e,s,root,key,cert,cmd=self.fixture(44)
        with sqlite3.connect(path) as db:db.execute("CREATE TRIGGER fail_receipt BEFORE INSERT ON sip_receipts BEGIN SELECT RAISE(ABORT,'fixture'); END")
        before=self.state(path)
        with self.assertRaises(sqlite3.IntegrityError):s.admit(cmd,key.sign(encode(cmd)))
        self.assertEqual(before,self.state(path))
        with sqlite3.connect(path) as db:db.execute("DROP TRIGGER fail_receipt")
        self.assertEqual(s.admit(cmd,key.sign(encode(cmd))).status,"admitted");e.invariants()

    def test_abrupt_exit_before_receipt_commit_allows_one_retry(self):
        path,e,s,root,key,cert,cmd=self.fixture(44)
        before=self.state(path);sig=key.sign(encode(cmd))
        code="""import sys,json,os
from experiments.continuity import AuthenticatedSIP
s=AuthenticatedSIP(sys.argv[1],'test','o',bytes.fromhex(sys.argv[2]),lambda:5,lambda now:0)
original=s._engine._auth
def crash(*a,**k):
    original(*a,**k)
    os._exit(73)
s._engine._auth=crash
s.admit(json.loads(sys.argv[3]),bytes.fromhex(sys.argv[4]))
raise AssertionError("crash not reached")
"""
        args=[str(path),root.public_key().public_bytes_raw().hex(),json.dumps(cmd),sig.hex()]
        result=subprocess.run([sys.executable,"-B","-c",code,*args],cwd=Path(__file__).resolve().parents[1],timeout=10)
        self.assertEqual(result.returncode,73)
        self.assertEqual(self.state(path),before)
        self.assertEqual(s.admit(cmd,sig).status,"admitted")
        self.assertEqual(s.admit(cmd,sig).status,"duplicate")
        e.invariants()
    def test_abrupt_exit_after_commit_does_not_readmit(self):
        path,e,s,root,key,cert,cmd=self.fixture(65)
        sig=key.sign(encode(cmd))
        code="""import sys,json,os
from experiments.continuity import AuthenticatedSIP
s=AuthenticatedSIP(sys.argv[1],'test','o',bytes.fromhex(sys.argv[2]),lambda:5,lambda now:0)
r=s.admit(json.loads(sys.argv[3]),bytes.fromhex(sys.argv[4]))
assert r.status=='admitted' and r.receipt is not None
os._exit(74)
"""
        args=[str(path),root.public_key().public_bytes_raw().hex(),json.dumps(cmd),sig.hex()]
        result=subprocess.run([sys.executable,"-B","-c",code,*args],cwd=Path(__file__).resolve().parents[1],timeout=10)
        self.assertEqual(result.returncode,74)
        before=self.state(path)
        r=s.admit(cmd,sig);self.assertEqual(r.status,"duplicate");self.assertIsNone(r.receipt)
        self.assertEqual(before,self.state(path))
        self.assertEqual(len(before["intent"]),1);self.assertEqual(len(before["sip_receipts"]),1);e.invariants()
