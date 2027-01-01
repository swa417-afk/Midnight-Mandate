"""Executable acceptance cases; all verifier evidence and keys are local fixtures."""
import copy
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import mldsa
from experiments.continuity import AuthenticatedSIP, encode, key_id, policy_digest
from experiments.reference import Engine, Refused
from experiments.vcp_durable import DurableVCP, ACTIONS, digest
from vcp_tsm import demo_profiles, State, ObligationClass, ProtocolError

class DurableTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'control.db'
        self.engine=Engine(self.path); self.engine.init(); self.engine.setup()
        self.root=mldsa.MLDSA65PrivateKey.generate()
        self.raw=self.root.public_key().public_bytes_raw()
        self.keys={'d1':mldsa.MLDSA44PrivateKey.generate(),'d2':mldsa.MLDSA87PrivateKey.generate()}
        self.now=5
        self.sip=AuthenticatedSIP(self.path,'local-vcp','o',self.raw,lambda:self.now,lambda _:0)
        self.sip.install()
        self.certs={}
        for d,suite in [('d1',44),('d2',87)]: self.enroll(d,self.keys[d],suite)
        self.old,self.new=demo_profiles()
        # Match exact synthetic deployment; this is not a Midnight network profile.
        self.old=type(self.old)(**{**asdict(self.old),'D':'local-vcp'})
        self.new=type(self.new)(**{**asdict(self.new),'D':'local-vcp'})
        self.v=self.open()
        scopes={a:('d2' if a in ('interrupt_cutover','finish_recovery') else 'd1') for a in ACTIONS}
        self.config=dict(kind='SWD-SIP/vcp-bootstrap/v1',deployment='local-vcp',owner='o',instance='fixture-1',
                         initial_profile=asdict(self.old),migration='d1',recovery='d2',scopes=scopes)
        self.v.install(self.config,self.root.sign(encode(self.config)))
        # Genuine application-level PQ authorization, not proof or native ledger acceptance.
        cert=self.certs['d1']; cmd=dict(kind='intent',version=2,policy_digest=cert['policy_digest'],
            deployment='local-vcp',owner='o',policy='p',delegation='d1',policy_version=1,epoch=1,suite=44,
            operation='op1',nonce='intent-1',asset='USDM',amount=20,period=0,deadline=30,destination='recipient',
            min_receive=20,max_fee=0)
        self.receipt=self.sip.authorize(cmd,self.keys['d1'].sign(encode(cmd)))
        self.counter=0
        self.event('record_reference_obligation',dict(transaction_id='op1',obligation_id='ob1',receipt_digest=hashlib.sha256(self.receipt).hexdigest()))
    def enroll(self,d,key,suite,prior=None):
        snap=self.sip.policy_snapshot('p',d)
        cert=dict(kind='credential',version=2,policy_snapshot=snap,policy_digest=policy_digest(snap),
            deployment='local-vcp',owner='o',root_key_id=key_id(65,self.raw),policy='p',delegation=d,
            policy_version=snap['policy_version'],epoch=1 if prior is None else prior[0]['epoch']+1,
            suite=suite,public_key=key.public_key().public_bytes_raw().hex(),previous_key_id='' if prior is None else key_id(prior[0]['suite'],prior[1].public_key().public_bytes_raw()),not_before=0,expires=100,nonce=f'cert-{d}-{suite}')
        self.sip.transition(cert,self.root.sign(encode(cert)),key.sign(encode(cert)),b'' if prior is None else prior[1].sign(encode(cert)))
        self.certs[d]=cert;self.keys[d]=key
    def open(self): return DurableVCP(AuthenticatedSIP(self.path,'local-vcp','o',self.raw,lambda:self.now,lambda _:0))
    def draft(self,action,args=None,d=None,**override):
        self.counter+=1
        d=d or self.config['scopes'][action]; cert=self.certs[d]
        return self.v.prepare(action,args or {},record_id=f'record-{self.counter}',nonce=f'nonce-{self.counter}',
                              delegation=d,expires=80)|override
    def submit(self,record,key=None):
        return self.v.submit(record,(key or self.keys[record['delegation']]).sign(encode(record)))
    def event(self,action,args=None,**kw):
        return self.submit(self.draft(action,args,**kw))
    def state(self): return self.v.read()
    def snap(self):
        with sqlite3.connect(self.path) as c:
            return tuple(c.execute('SELECT * FROM '+t+' ORDER BY 1').fetchall() for t in ['vcp_bootstrap','vcp_tip','vcp_events','scope','period','intent','sip_receipts'])
    def denied(self,fn):
        before=self.snap()
        with self.assertRaises((Refused,ProtocolError)): fn()
        self.assertEqual(before,self.snap())
    def threat(self):
        self.event('report_threat',{'impacted':[self.old.profile_id]})
    def shadow(self,profile=None):
        self.threat();self.event('contain');self.event('start_shadow_verification',{'profile':asdict(profile or self.new)})
    def assessment(self,good=True):
        self.event('assess_equivalence',dict(relation_equivalent=good,privacy_assessed=True,soundness_assessed=True,
            implementation_assessed=True,outcomes={'op1':{'old_verifier_accepts':True,'new_verifier_accepts':False}}))
    def ready(self): self.shadow();self.assessment()
    def start(self): self.ready();self.event('begin_cutover')
    def test_valid_signed_commit_reopen_identity_and_economics(self):
        before=self.engine.snapshot(); origin=self.state().obligations['ob1'].identity
        self.start();self.assertEqual(self.state().epoch,0)
        self.assertEqual(self.state().active_profiles,{self.old.profile_id})
        self.event('commit_cutover');self.v=self.open();m=self.state()
        self.assertEqual(m.state,State.RECOVERED);self.assertEqual(m.epoch,1)
        self.assertEqual(m.active_profiles,{self.new.profile_id})
        self.assertEqual(m.historical_verifier_sets[0],frozenset({self.old.profile_id}))
        self.assertEqual(m.obligations['ob1'].identity,origin)
        self.assertEqual(m.obligations['ob1'].classification,ObligationClass.DISPUTED)
        self.assertEqual(self.sip.receipt('op1'),self.receipt)
        self.assertEqual(before,self.engine.snapshot())
        self.event('finish_recovery');self.assertEqual(self.open().read().state,State.NORMAL)
    def test_forged_wrong_scope_and_expired(self):
        r=self.draft('report_threat',{'impacted':[self.old.profile_id]})
        self.denied(lambda:self.submit(r,self.keys['d2']))
        wrong=self.draft('report_threat',{'impacted':[self.old.profile_id]},d='d2')
        self.denied(lambda:self.submit(wrong))
        self.now=80;self.denied(lambda:self.submit(r))
    def test_revocation_before_commit(self):
        self.start();r=self.draft('commit_cutover')
        self.engine.revoke('d1','o')
        self.denied(lambda:self.submit(r))
        self.event('interrupt_cutover',{'completed_steps':[]})
        self.assertEqual(self.state().epoch,0)
    def test_new_policy_cannot_reuse_previous_cutover_approval(self):
        self.start()
        self.engine.bump('p','o')
        prior=(self.certs['d1'],self.keys['d1'])
        self.enroll('d1',mldsa.MLDSA65PrivateKey.generate(),65,prior)
        # Current signed credential is valid, but the earlier approval bound policy 1.
        self.denied(lambda:self.event('commit_cutover'))
        self.assertEqual(self.state().epoch,0)
    def test_wrong_bootstrap_signature_and_cross_instance(self):
        with self.assertRaises(Refused):
            self.v._config({**self.config,'instance':'another'},self.root.sign(encode(self.config)))
        r=self.draft('report_threat',{'impacted':[self.old.profile_id]})
        r['instance']='another';self.denied(lambda:self.submit(r))
    def test_invalid_or_missing_assessment_evidence_does_not_advance(self):
        self.shadow()
        for args in ({},dict(relation_equivalent=1,privacy_assessed=True,soundness_assessed=True,
                            implementation_assessed=True,outcomes={})):
            self.denied(lambda:self.event('assess_equivalence',args))
        self.denied(lambda:self.event('begin_cutover'))
        self.assertEqual(self.state().state,State.SHADOW_VERIFICATION)
    def test_signed_wrong_record_id_and_receipt_digest(self):
        # A second fixture cannot be created by substituting an unrelated receipt.
        self.denied(lambda:self.event('record_reference_obligation',dict(
            transaction_id='missing',obligation_id='other',receipt_digest=hashlib.sha256(self.receipt).hexdigest())))
        self.denied(lambda:self.event('record_reference_obligation',dict(
            transaction_id='op1',obligation_id='other',receipt_digest='0'*64)))
        self.assertEqual(set(self.state().obligations),{'ob1'})
    def test_reconstructed_model_mutation_is_not_persistence(self):
        detached=self.state()
        detached.active_profiles.clear();detached.obligations.clear()
        self.assertEqual(self.state().active_profiles,{self.old.profile_id})
        self.assertEqual(set(self.state().obligations),{'ob1'})
    def test_admission_evidence_and_decision_log_signature_tamper(self):
        self.threat()
        with sqlite3.connect(self.path) as c:
            seq,body=c.execute('SELECT sequence,entry FROM vcp_events ORDER BY sequence DESC LIMIT 1').fetchone()
            old=json.loads(body);changed=copy.deepcopy(old)
            changed['command']['arguments']['impacted']=[self.new.profile_id]
            # Even recomputing the local digest and tip does not forge signature.
            changed['command']['evidence_digest']=digest(dict(action=changed['command']['action'],
                record_id=changed['command']['record_id'],arguments=changed['command']['arguments']))
            pin=digest(changed)
            c.execute('UPDATE vcp_events SET entry=?,entry_digest=? WHERE sequence=?',(encode(changed),pin,seq))
            c.execute('UPDATE vcp_tip SET head=?',(pin,))
        with self.assertRaises((Refused,ProtocolError)):self.state()
    def test_wrong_deployment_epoch_profile_evidence_and_credential(self):
        r=self.draft('report_threat',{'impacted':[self.old.profile_id]})
        for field,val in [('deployment','other'),('instance','other'),('epoch',2),('active_profile','x'),('candidate_profile','x'),
                          ('head','0'*64),('evidence_digest','0'*64),('key_epoch',2),('policy_digest','0'*64),('policy_version',2),('suite',65)]:
            with self.subTest(field=field):self.denied(lambda:self.submit({**r,field:val}))
        sig=self.keys['d1'].sign(encode(r));r['arguments']['impacted']=[self.new.profile_id]
        self.denied(lambda:self.v.submit(r,sig))
    def test_nonce_and_stale_sequence(self):
        r=self.draft('report_threat',{'impacted':[self.old.profile_id]});self.submit(r)
        self.denied(lambda:self.submit(r))
        c=self.draft('contain',nonce=r['nonce']);self.denied(lambda:self.submit(c))
    def test_shadow_cannot_activate_and_false_assessment_cannot_commit(self):
        self.shadow();self.denied(lambda:self.event('begin_cutover'))
        self.denied(lambda:self.event('commit_cutover'))
        self.assessment(False);self.denied(lambda:self.event('begin_cutover'))
        self.assertEqual(self.state().active_profiles,{self.old.profile_id})
    def test_concurrent_competing_cutover(self):
        self.start();a=self.draft('commit_cutover');b=self.draft('commit_cutover')
        barrier=Barrier(2)
        def run(r):
            barrier.wait()
            try:self.submit(r);return 'committed'
            except (Refused,ProtocolError):return 'rejected'
        with ThreadPoolExecutor(2) as p:self.assertCountEqual(p.map(run,[a,b]),['committed','rejected'])
        self.assertEqual(self.state().epoch,1)
    def test_interrupted_transaction_rollback(self):
        self.start();cmd=self.draft('commit_cutover');before=self.snap()
        with patch.object(DurableVCP,'_persist',side_effect=RuntimeError('injected interruption')):
            with self.assertRaises(RuntimeError):self.submit(cmd)
        self.assertEqual(before,self.snap())
        self.assertEqual(self.open().read().state,State.CUTOVER_IN_PROGRESS)
        self.submit(cmd);self.assertEqual(self.open().read().epoch,1)
    def test_abrupt_process_exit_before_and_after_commit(self):
        self.start();cmd=self.draft('commit_cutover');sig=self.keys['d1'].sign(encode(cmd))
        packet=json.dumps([cmd,sig.hex(),self.raw.hex()])
        code="""import json,os,sys
from experiments.continuity import AuthenticatedSIP
from experiments.vcp_durable import DurableVCP
cmd,sig,root=json.loads(sys.argv[2]); v=DurableVCP(AuthenticatedSIP(sys.argv[1],'local-vcp','o',bytes.fromhex(root),lambda:5,lambda _:0))
if sys.argv[3]=='before':
 original=v._persist
 def crash(*args):
  original(*args);os._exit(77)
 v._persist=crash
v.submit(cmd,bytes.fromhex(sig));os._exit(78)
"""
        for phase,exitcode,epoch in [('before',77,0),('after',78,1)]:
            run=subprocess.run([sys.executable,'-c',code,str(self.path),packet,phase],capture_output=True,text=True)
            self.assertEqual(run.returncode,exitcode,run.stderr)
            self.assertEqual(self.open().read().epoch,epoch)
        self.denied(lambda:self.v.submit(cmd,sig))
    def test_retired_profile_exact_identity_cannot_reactivate(self):
        self.start();self.event('commit_cutover');self.event('finish_recovery')
        self.event('report_threat',{'impacted':[self.new.profile_id]});self.event('contain')
        self.denied(lambda:self.event('start_shadow_verification',{'profile':asdict(self.old)}))
        self.assertEqual(self.state().active_profiles,{self.new.profile_id})
    def test_lost_admission_record_fails_closed(self):
        self.start();rid=self.state().assessment_record_id
        self.event('mark_admission_record_unavailable',{'admission_id':rid})
        self.assertEqual(self.state().state,State.CONTAINED)
        self.denied(lambda:self.event('commit_cutover'))
    def test_historical_receipt_after_key_rotation_and_replay(self):
        self.start();old=self.draft('commit_cutover')
        prior=self.certs['d1'],self.keys['d1']
        self.enroll('d1',mldsa.MLDSA65PrivateKey.generate(),65,prior)
        self.denied(lambda:self.submit(old,prior[1]))
        self.event('commit_cutover');self.assertEqual(self.state().epoch,1)
        self.assertEqual(self.sip.receipt('op1'),self.receipt)
    def test_mldsa87_migration_scope_end_to_end(self):
        prior=self.certs['d1'],self.keys['d1']
        self.enroll('d1',mldsa.MLDSA87PrivateKey.generate(),87,prior)
        self.start();self.event('commit_cutover');self.event('finish_recovery')
        m=self.open().read()
        self.assertEqual((m.epoch,m.state),(1,State.NORMAL))
        self.assertEqual(set(m.obligations),{'ob1'})
        self.assertEqual(self.sip.receipt('op1'),self.receipt)
    def test_verification_provider_failure_does_not_commit(self):
        self.start();cmd=self.draft('commit_cutover');sig=self.keys['d1'].sign(encode(cmd));before=self.snap()
        with patch('experiments.vcp_durable._verify',side_effect=RuntimeError('synthetic provider outage')):
            with self.assertRaises(RuntimeError):self.v.submit(cmd,sig)
        self.assertEqual(before,self.snap())
        self.assertEqual(self.open().read().epoch,0)
    def test_corrupt_journal_rejects_read(self):
        self.threat()
        with sqlite3.connect(self.path) as c:c.execute('DELETE FROM vcp_events WHERE sequence=(SELECT MAX(sequence) FROM vcp_events)')
        with self.assertRaises((Refused,ProtocolError)):self.state()

if __name__=='__main__':unittest.main()
