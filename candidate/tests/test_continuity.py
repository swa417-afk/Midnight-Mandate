import copy
import hashlib
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import mldsa
from experiments.reference import Engine, Refused
from experiments.continuity import AuthenticatedSIP, encode, key_id, verify_historical, policy_digest

class ContinuityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"db"
        self.e=Engine(self.path); self.e.init(); self.e.setup()
        self.root=mldsa.MLDSA65PrivateKey.generate()
        self.agent=mldsa.MLDSA44PrivateKey.generate()
        self.next=mldsa.MLDSA65PrivateKey.generate()
        self.now=5
        self.s=self.open()
        self.s.install()
        self.enrollment=self.cert(self.agent,44,1,"initial","")
        self.s.transition(self.enrollment,self.root.sign(encode(self.enrollment)),self.agent.sign(encode(self.enrollment)))
    def open(self):
        return AuthenticatedSIP(self.path,"local-test","o",self.root.public_key().public_bytes_raw(),lambda:self.now,lambda now:0)
    def cert(self,key,suite,epoch,nonce,previous):
        snapshot=self.s.policy_snapshot("p","d1")
        return dict(kind="credential",version=2,policy_snapshot=snapshot,policy_digest=policy_digest(snapshot),deployment="local-test",owner="o",root_key_id=key_id(65,self.root.public_key().public_bytes_raw()),policy="p",delegation="d1",policy_version=1,epoch=epoch,suite=suite,public_key=key.public_key().public_bytes_raw().hex(),previous_key_id=previous,not_before=0,expires=100,nonce=nonce)
    def rotation(self,key=None,suite=65,epoch=2,nonce="rotation"):
        key=key or self.next
        cert=self.cert(key,suite,epoch,nonce,key_id(44,self.agent.public_key().public_bytes_raw()))
        return cert,self.root.sign(encode(cert)),key.sign(encode(cert)),self.agent.sign(encode(cert))
    def cmd(self,op="a",epoch=1,suite=44,amount=20,**kw):
        return dict(kind="intent",version=2,policy_digest=policy_digest(self.s.policy_snapshot("p","d1")),deployment="local-test",owner="o",policy="p",delegation="d1",policy_version=1,epoch=epoch,suite=suite,operation=op,nonce=op,asset="USDM",amount=amount,period=0,deadline=30,destination="recipient",min_receive=amount,max_fee=0,**kw)
    def submit(self,cmd,key=None):
        return self.s.authorize(cmd,(key or self.agent).sign(encode(cmd)))
    def state(self):
        with sqlite3.connect(self.path) as c:
            return {t:c.execute('SELECT * FROM '+t+' ORDER BY 1').fetchall() for t in ('scope','period','intent','event','sip_credentials','sip_receipts')}
    def denied(self,fn):
        before=self.state()
        with self.assertRaises(Refused):fn()
        self.assertEqual(before,self.state())
    def historical(self,receipt,pin=None,root=None):
        return verify_historical(receipt,pin or hashlib.sha256(receipt).hexdigest(),deployment="local-test",owner="o",owner_public_key=root or self.root.public_key().public_bytes_raw())
    def test_history_survives_rotation_without_new_authority(self):
        receipt=self.submit(self.cmd()); pin=hashlib.sha256(receipt).hexdigest()
        self.s.transition(*self.rotation()); self.s=self.open()
        self.assertEqual(receipt,self.s.receipt("a"))
        self.assertEqual(self.historical(receipt,pin)["operation"],"a")
        self.denied(lambda:self.submit(self.cmd("b")))
        new=self.submit(self.cmd("b",2,65),self.next)
        self.assertEqual(self.historical(new)["operation"],"b")
        self.e.invariants()
    def test_unsigned_or_wrong_signature_denied(self):
        cmd=self.cmd()
        self.denied(lambda:self.s.authorize(cmd,b""))
        self.denied(lambda:self.s.authorize(cmd,self.next.sign(encode(cmd))))
        sig=self.agent.sign(encode(cmd)); cmd["amount"]=21
        self.denied(lambda:self.s.authorize(cmd,sig))
    def test_context_and_policy_binding(self):
        for field,value in (("deployment","other"),("owner","x"),("asset","ADA"),("policy_version",2),("suite",65),("epoch",2),("amount",True),("deadline",5)):
            cmd=self.cmd(); cmd[field]=value
            self.denied(lambda:self.submit(cmd))
        self.e.bump("p","o")
        self.denied(lambda:self.submit(self.cmd()))
    def test_replay_and_caps(self):
        cmd=self.cmd(amount=90); self.submit(cmd)
        self.denied(lambda:self.submit(cmd))
        self.denied(lambda:self.submit(self.cmd("b",amount=11)))
        self.e.invariants()
    def test_rotation_requires_all_signatures_and_monotonic_epoch(self):
        cert,owner,new,old=self.rotation()
        for arguments in ((cert,b"",new,old),(cert,owner,b"",old),(cert,owner,new,b""),self.rotation(epoch=3)):
            self.denied(lambda:self.s.transition(*arguments))
        self.s.transition(cert,owner,new,old)
        self.denied(lambda:self.s.transition(cert,owner,new,old))
        cert=self.cert(self.agent,44,3,"downgrade",key_id(65,self.next.public_key().public_bytes_raw()))
        self.denied(lambda:self.s.transition(cert,self.root.sign(encode(cert)),self.agent.sign(encode(cert)),self.next.sign(encode(cert))))
    def test_reuse_of_retired_key_is_denied(self):
        # A same-suite rotation is legitimate; returning to an earlier key is not.
        self.s.transition(*self.rotation(key=self.next))
        successor=mldsa.MLDSA65PrivateKey.generate()
        cert=self.cert(successor,65,3,"second",key_id(65,self.next.public_key().public_bytes_raw()))
        self.s.transition(cert,self.root.sign(encode(cert)),successor.sign(encode(cert)),self.next.sign(encode(cert)))
        cert=self.cert(self.next,65,4,"reused",key_id(65,successor.public_key().public_bytes_raw()))
        self.denied(lambda:self.s.transition(cert,self.root.sign(encode(cert)),self.next.sign(encode(cert)),successor.sign(encode(cert))))
    def test_period_cannot_be_chosen_by_agent(self):
        cmd=self.cmd();cmd["period"]=999
        self.denied(lambda:self.submit(cmd))
    def test_nonce_bound_to_delegation_not_operation(self):
        first=self.cmd(); self.submit(first)
        duplicate=self.cmd("b"); duplicate["nonce"]=first["nonce"]
        self.denied(lambda:self.submit(duplicate))
    def test_deployment_and_root_pinned_on_reopen(self):
        wrong=AuthenticatedSIP(self.path,"other","o",self.root.public_key().public_bytes_raw(),lambda:self.now,lambda now:0)
        self.denied(lambda:wrong.authorize(self.cmd(),self.agent.sign(encode(self.cmd()))))
        wrong=AuthenticatedSIP(self.path,"local-test","o",self.next.public_key().public_bytes_raw(),lambda:self.now,lambda now:0)
        self.denied(lambda:wrong.receipt("a"))
    def test_historical_after_expiry_freeze_and_restart(self):
        receipt=self.submit(self.cmd()); pin=hashlib.sha256(receipt).hexdigest()
        self.now=110; self.e.freeze("o","o"); self.s=self.open()
        self.denied(lambda:self.submit(self.cmd("b")))
        self.assertEqual(receipt,self.s.receipt("a"))
        self.assertEqual(self.historical(receipt,pin)["operation"],"a")
    def test_mldsa_87_rotation(self):
        successor=mldsa.MLDSA87PrivateKey.generate()
        self.s.transition(*self.rotation(key=successor,suite=87))
        receipt=self.submit(self.cmd("a",2,87),successor)
        self.assertEqual(self.historical(receipt)["suite"],87)
    def test_frozen_revoked_and_expired(self):
        self.e.revoke("d1","o")
        self.denied(lambda:self.submit(self.cmd()))
        self.denied(lambda:self.s.transition(*self.rotation()))
    def test_provider_failure_fails_closed(self):
        with patch("experiments.continuity._verify",side_effect=RuntimeError("provider unavailable")):
            before=self.state()
            with self.assertRaises(RuntimeError):self.submit(self.cmd())
            self.assertEqual(before,self.state())
    def test_historical_pin_and_trust_required(self):
        receipt=self.submit(self.cmd())
        with self.assertRaises(Refused):self.historical(receipt,"0"*64)
        with self.assertRaises(Refused):self.historical(receipt,root=self.next.public_key().public_bytes_raw())
        altered=json.loads(receipt); altered["accepted_at"]=6
        with self.assertRaises(Refused):self.historical(encode(altered),hashlib.sha256(receipt).hexdigest())
        altered=json.loads(receipt); altered["intent"]["amount"]=21
        with self.assertRaises(Refused):self.historical(encode(altered))
    def test_receipt_write_failure_rolls_back_accounting(self):
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TRIGGER fail_receipt BEFORE INSERT ON sip_receipts BEGIN SELECT RAISE(ABORT,'fixture'); END")
        before=self.state()
        with self.assertRaises(sqlite3.IntegrityError):self.submit(self.cmd())
        self.assertEqual(before,self.state()); self.e.invariants()
    def test_rotation_authorization_race(self):
        barrier=Barrier(2)
        cmd=self.cmd()
        def authorize():
            barrier.wait()
            try:return self.s.authorize(cmd,self.agent.sign(encode(cmd)))
            except Refused:return None
        def rotate():
            barrier.wait(); self.s.transition(*self.rotation())
        with ThreadPoolExecutor(2) as pool:
            a=pool.submit(authorize); b=pool.submit(rotate); b.result(); receipt=a.result()
        if receipt is not None:self.assertEqual(self.historical(receipt)["operation"],"a")
        else:self.assertEqual(self.state()["intent"],[])
        self.denied(lambda:self.submit(self.cmd("b")))
        self.e.invariants()

if __name__=="__main__":unittest.main()
