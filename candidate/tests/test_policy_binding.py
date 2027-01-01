"""Security boundary tests for the v2 signed policy configuration."""
import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from unittest.mock import patch
from experiments import continuity as module
from cryptography.hazmat.primitives.asymmetric import mldsa
from experiments.reference import Engine, Refused
from experiments.continuity import AuthenticatedSIP, encode, key_id, policy_digest, verify_historical
# Import helper as module, not exported TestCase (avoid duplicate discovery).
from tests import test_continuity as fixtures

class PolicyBindingTests(fixtures.ContinuityTests):
    # Inherited tests qualify the same authenticated boundary with version 2.
    def mutate(self,sql,values=()):
        with sqlite3.connect(self.path) as c:c.execute(sql,values)
    def test_same_version_cap_change_blocks_old_signed_request(self):
        cmd=self.cmd(amount=150)
        self.mutate("UPDATE scope SET ac=200,ec=200,oc=200")
        self.denied(lambda:self.submit(cmd))
        self.denied(lambda:self.submit(self.cmd("fresh-digest",amount=150)))
    def test_each_static_scope_field_enforced(self):
        for scope in ("o","p","d1"):
            for column in ("ac","ec","oc"):
                cmd=self.cmd()
                self.mutate(f"UPDATE scope SET {column}=101 WHERE id=?",(scope,))
                try:self.denied(lambda:self.submit(cmd))
                finally:self.mutate(f"UPDATE scope SET {column}=100 WHERE id=?",(scope,))
        for sql in ("UPDATE policy SET mode='policy' WHERE id='p'","UPDATE delegation SET agent='other' WHERE id='d1'","UPDATE scope SET asset='ADA' WHERE id='d1'","UPDATE scope SET owner='other' WHERE id='d1'"):
            with self.subTest(sql=sql):
                cmd=self.cmd()
                with sqlite3.connect(self.path) as c:
                    # Committed change required for admission on another connection.
                    c.execute(sql)
                self.denied(lambda:self.submit(cmd))
                self.mutate("UPDATE policy SET mode='delegation' WHERE id='p'")
                self.mutate("UPDATE delegation SET agent='d1' WHERE id='d1'")
                self.mutate("UPDATE scope SET asset='USDM',owner='o' WHERE id='d1'")
    def test_same_version_rotation_cannot_launder_changed_caps(self):
        self.mutate("UPDATE scope SET ac=200,ec=200,oc=200")
        self.denied(lambda:self.s.transition(*self.rotation()))
    def test_explicit_versioned_reauthorization_preserves_old_receipt_and_reservations(self):
        first=self.submit(self.cmd(amount=70));pin=hashlib.sha256(first).hexdigest()
        self.mutate("UPDATE scope SET ac=200,ec=200,oc=200")
        self.e.bump("p","o")
        cert=self.cert(self.next,65,2,"rotation-policy-v2",key_id(44,self.agent.public_key().public_bytes_raw()))
        cert["policy_version"]=2
        self.s.transition(cert,self.root.sign(encode(cert)),self.next.sign(encode(cert)),self.agent.sign(encode(cert)))
        cmd=self.cmd("after",2,65,amount=131);cmd["policy_version"]=2
        self.denied(lambda:self.submit(cmd,self.next))
        cmd=self.cmd("after",2,65,amount=130);cmd["policy_version"]=2
        second=self.submit(cmd,self.next)
        self.assertEqual(self.historical(first,pin)["amount"],70)
        self.assertEqual(self.s.receipt("a"),first)
        self.assertEqual(self.historical(second)["amount"],130)
        self.e.invariants()
        self.assertEqual({r[-1] for r in self.e.snapshot()["scope"] if r[0] in ("o","p","d1")},{200})
    def test_lowered_caps_cannot_discard_open_or_historical_obligation(self):
        receipt=self.submit(self.cmd(amount=80));pin=hashlib.sha256(receipt).hexdigest()
        self.mutate("UPDATE scope SET ac=50,ec=50,oc=50")
        self.e.bump("p","o")
        cert=self.cert(self.next,65,2,"lowered",key_id(44,self.agent.public_key().public_bytes_raw()))
        cert["policy_version"]=2
        self.denied(lambda:self.s.transition(cert,self.root.sign(encode(cert)),self.next.sign(encode(cert)),self.agent.sign(encode(cert))))
        self.assertEqual(self.historical(receipt,pin)["amount"],80)
        self.assertEqual(self.s.receipt("a"),receipt)
        self.assertEqual({r[-1] for r in self.e.snapshot()["scope"] if r[0] in ("o","p","d1")},{80})
    def test_root_cannot_be_registered_as_delegate_key(self):
        cert=self.cert(self.root,65,2,"root-as-agent",key_id(44,self.agent.public_key().public_bytes_raw()))
        self.denied(lambda:self.s.transition(cert,self.root.sign(encode(cert)),self.root.sign(encode(cert)),self.agent.sign(encode(cert))))
    def test_wrong_policy_digest_or_snapshot_fails_even_when_signed(self):
        cmd=self.cmd();cmd["policy_digest"]="0"*64
        self.denied(lambda:self.submit(cmd))
        cert,_,_,_=self.rotation()
        cert["policy_snapshot"]["scopes"][0]["oc"]=999
        self.denied(lambda:self.s.transition(cert,self.root.sign(encode(cert)),self.next.sign(encode(cert)),self.agent.sign(encode(cert))))
        cert["policy_digest"]=policy_digest(cert["policy_snapshot"])
        self.denied(lambda:self.s.transition(cert,self.root.sign(encode(cert)),self.next.sign(encode(cert)),self.agent.sign(encode(cert))))
    def test_receipt_policy_tamper_fails_even_with_new_pin(self):
        receipt=self.submit(self.cmd());record=json.loads(receipt)
        record["credentials"][-1]["credential"]["policy_snapshot"]["scopes"][0]["oc"]=999
        record["credentials"][-1]["credential"]["policy_digest"]=policy_digest(record["credentials"][-1]["credential"]["policy_snapshot"])
        with self.assertRaises(Refused):self.historical(encode(record))
    def test_config_commit_before_admission_rejects(self):
        cmd=self.cmd(); started=Event()
        with ThreadPoolExecutor(1) as pool:
            with self.e.transaction() as c:
                c.execute("UPDATE scope SET ac=200,ec=200,oc=200")
                def request():
                    started.set()
                    return self.submit(cmd)
                future=pool.submit(request)
                self.assertTrue(started.wait(3))
            with self.assertRaises(Refused):future.result(timeout=5)
        self.assertEqual(self.state()["intent"],[])
    def test_admission_holds_configuration_lock_through_receipt(self):
        cmd=self.cmd();inside=Event();release=Event();updater_started=Event()
        verify=module._verify
        def held_verify(*args):
            if not inside.is_set():
                inside.set()
                if not release.wait(5):raise RuntimeError("test synchronization timeout")
            return verify(*args)
        def update():
            updater_started.set()
            self.mutate("UPDATE scope SET ac=200,ec=200,oc=200")
        with ThreadPoolExecutor(2) as pool, patch("experiments.continuity._verify",side_effect=held_verify):
            a=pool.submit(self.submit,cmd)
            try:
                self.assertTrue(inside.wait(3))
                b=pool.submit(update)
                self.assertTrue(updater_started.wait(3))
                self.assertFalse(b.done())
            finally:release.set()
            receipt=a.result(timeout=5);b.result(timeout=5)
        self.assertEqual(self.historical(receipt)["operation"],"a")
        self.denied(lambda:self.submit(self.cmd("after")))
    def test_config_update_race_serializes_with_admission(self):
        cmd=self.cmd();barrier=Barrier(2)
        def submit():
            barrier.wait()
            try:return self.submit(cmd)
            except Refused:return None
        def change():
            barrier.wait();self.mutate("UPDATE scope SET ac=200,ec=200,oc=200")
        with ThreadPoolExecutor(2) as pool:
            a=pool.submit(submit);b=pool.submit(change);b.result();receipt=a.result()
        if receipt is not None:
            self.assertEqual(self.historical(receipt)["operation"],"a")
        self.denied(lambda:self.submit(self.cmd("b")))
        self.e.invariants()

# Only discover new tests here; inherited tests are already run in the original test module.
for name in list(fixtures.ContinuityTests.__dict__):
    if name.startswith("test_"):setattr(PolicyBindingTests,name,None)

class LegacyCompatibility(unittest.TestCase):
    def test_actual_v1_receipt_verifies_without_rewriting_and_v1_admission_is_retired(self):
        path=Path(__file__).resolve().parents[2]/"baseline"/"experiments"/"continuity.py"
        spec=importlib.util.spec_from_file_location("experiments._legacy_continuity",path)
        legacy=importlib.util.module_from_spec(spec);spec.loader.exec_module(legacy)
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db";e=Engine(db);e.init();e.setup()
            root=mldsa.MLDSA65PrivateKey.generate();old=mldsa.MLDSA44PrivateKey.generate();new=mldsa.MLDSA65PrivateKey.generate()
            raw=root.public_key().public_bytes_raw()
            previous=legacy.AuthenticatedSIP(db,"deployment","o",raw,lambda:5,lambda now:0)
            previous.install()
            cert=dict(kind="credential",version=1,deployment="deployment",owner="o",root_key_id=key_id(65,raw),policy="p",delegation="d1",policy_version=1,epoch=1,suite=44,public_key=old.public_key().public_bytes_raw().hex(),previous_key_id="",not_before=0,expires=100,nonce="credential-1")
            previous.transition(cert,root.sign(encode(cert)),old.sign(encode(cert)))
            cmd=dict(kind="intent",version=1,deployment="deployment",owner="o",policy="p",delegation="d1",policy_version=1,epoch=1,suite=44,operation="v1",nonce="v1",asset="USDM",amount=20,period=0,deadline=30,destination="recipient",min_receive=20,max_fee=0)
            receipt=previous.authorize(cmd,old.sign(encode(cmd)));pin=hashlib.sha256(receipt).hexdigest()
            current=AuthenticatedSIP(db,"deployment","o",raw,lambda:5,lambda now:0)
            self.assertEqual(current.receipt("v1"),receipt)
            self.assertEqual(verify_historical(receipt,pin,deployment="deployment",owner="o",owner_public_key=raw),cmd)
            cmd2={**cmd,"operation":"legacy-try","nonce":"legacy-try"}
            before=e.snapshot()
            with self.assertRaises(Refused):current.authorize(cmd2,old.sign(encode(cmd2)))
            self.assertEqual(before,e.snapshot())
            snapshot=current.policy_snapshot("p","d1")
            newcert={**cert,"version":2,"policy_snapshot":snapshot,"policy_digest":policy_digest(snapshot),"epoch":2,"suite":65,"public_key":new.public_key().public_bytes_raw().hex(),"previous_key_id":key_id(44,old.public_key().public_bytes_raw()),"nonce":"credential-2"}
            current.transition(newcert,root.sign(encode(newcert)),new.sign(encode(newcert)),old.sign(encode(newcert)))
            cmd2={**cmd,"version":2,"policy_digest":policy_digest(snapshot),"epoch":2,"suite":65,"operation":"v2","nonce":"v2"}
            second=current.authorize(cmd2,new.sign(encode(cmd2)))
            self.assertEqual(verify_historical(second,hashlib.sha256(second).hexdigest(),deployment="deployment",owner="o",owner_public_key=raw),cmd2)
            self.assertEqual(current.receipt("v1"),receipt)
            # Legacy structure cannot be admitted as a successor.
            downgrade={**cert,"epoch":3,"suite":65,"public_key":root.public_key().public_bytes_raw().hex(),"previous_key_id":key_id(65,new.public_key().public_bytes_raw()),"nonce":"credential-3"}
            with self.assertRaises(Refused):current.transition(downgrade,root.sign(encode(downgrade)),root.sign(encode(downgrade)),new.sign(encode(downgrade)))
            e.invariants()
