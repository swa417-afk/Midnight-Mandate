"""Run with python -B -m experiments.continuity_demo (synthetic local data only)."""
import hashlib
import json
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mldsa
from .reference import Engine, Refused
from .continuity import AuthenticatedSIP, encode, key_id, verify_historical, policy_digest

def main():
    with tempfile.TemporaryDirectory() as directory:
        path=Path(directory)/"reference.sqlite"
        e=Engine(path);e.init();e.setup()
        root=mldsa.MLDSA65PrivateKey.generate()
        root_raw=root.public_key().public_bytes_raw()
        old=mldsa.MLDSA44PrivateKey.generate()
        new=mldsa.MLDSA65PrivateKey.generate()
        def open_sip():return AuthenticatedSIP(path,"demo-deployment","o",root_raw,lambda:5,lambda now:0)
        sip=open_sip();sip.install()
        def credential(key,suite,epoch,previous):
            snapshot=sip.policy_snapshot("p","d1")
            return dict(kind="credential",version=2,policy_snapshot=snapshot,policy_digest=policy_digest(snapshot),deployment="demo-deployment",owner="o",root_key_id=key_id(65,root_raw),policy="p",delegation="d1",policy_version=1,epoch=epoch,suite=suite,public_key=key.public_key().public_bytes_raw().hex(),previous_key_id=previous,not_before=0,expires=100,nonce=f"credential-{epoch}")
        def intent(op,epoch,suite):
            return dict(kind="intent",version=2,policy_digest=policy_digest(sip.policy_snapshot("p","d1")),deployment="demo-deployment",owner="o",policy="p",delegation="d1",policy_version=1,epoch=epoch,suite=suite,operation=op,nonce=op,asset="USDM",amount=20,period=0,deadline=30,destination="recipient",min_receive=20,max_fee=0)
        first=credential(old,44,1,"")
        message=encode(first)
        sip.transition(first,root.sign(message),old.sign(message))
        command=intent("historic",1,44)
        receipt=sip.authorize(command,old.sign(encode(command)))
        # Simulate retention by an independent relying party before rotation.
        pin=hashlib.sha256(receipt).hexdigest()
        rotation=credential(new,65,2,key_id(44,old.public_key().public_bytes_raw()))
        message=encode(rotation)
        sip.transition(rotation,root.sign(message),new.sign(message),old.sign(message))
        sip=open_sip()
        historic=verify_historical(sip.receipt("historic"),pin,deployment="demo-deployment",owner="o",owner_public_key=root_raw)
        blocked=intent("new-from-retired",1,44)
        try:
            sip.authorize(blocked,old.sign(encode(blocked)))
        except Refused as exc: rejection=str(exc)
        else: raise AssertionError("retired credential accepted")
        current=intent("current",2,65)
        sip.authorize(current,new.sign(encode(current)))
        e.invariants()
        snap=e.snapshot()
        assert len(snap["intent"])==2 and all(r[-1]==40 for r in snap["scope"] if r[0] in ("o","p","d1"))
        print(json.dumps({"classification":"local synthetic SQLite plus real ML-DSA signatures; pin retention simulated","historic_receipt_unchanged":sip.receipt("historic")==receipt,"historical_operation":historic["operation"],"historic_suite":historic["suite"],"historic_epoch":historic["epoch"],"retired_key_new_intent":rejection,"new_operation":"current","current_suite":65,"current_epoch":2,"reservations":2,"reserved_units_each_scope":40,"accounting_invariants":"passed"},indent=2))
if __name__=="__main__":main()
