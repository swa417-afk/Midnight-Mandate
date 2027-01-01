"""Authenticated local persistence adapter for unmodified VCP-TSM 0.1.2.

SIP's current signed delegation controls authenticate each journal entry.
The proof outcomes are still synthetic. The root-signed role assignment is
fixture provisioning, not a selected production authority policy.
No economic execution is exposed by this adapter.
"""
import hashlib
import json
from dataclasses import asdict
from .continuity import (
    encode, _fields, _hex, _int, _label, _verify, _check_chain,
    key_id, SUITES, verify_historical,
)
from .reference import require
from vcp_tsm import ContinuityModel, VerifierProfile, ProofOutcome

ACTIONS = frozenset(("record_reference_obligation","report_threat","contain",
    "start_shadow_verification","assess_equivalence","begin_cutover","commit_cutover",
    "interrupt_cutover","abort_candidate","finish_recovery","mark_admission_record_unavailable"))
MIGRATION = frozenset(("contain","assess_equivalence","begin_cutover","commit_cutover","abort_candidate"))
RECOVERY = frozenset(("interrupt_cutover","finish_recovery"))
TARGET_NEXT = frozenset(("start_shadow_verification","assess_equivalence","begin_cutover","commit_cutover"))
CONFIG = frozenset("kind deployment owner instance initial_profile migration recovery scopes".split())
COMMAND = frozenset("kind deployment owner instance bootstrap head sequence epoch target_epoch state active_profile candidate_profile admission_digest action arguments evidence_digest record_id nonce delegation policy policy_version policy_digest key_epoch suite expires".split())
ENTRY = frozenset("command signature credentials accepted_at reference_receipt".split())
CERT_FIELDS = ("deployment","owner","delegation","policy","policy_version","policy_digest","suite")
FLAGS = ("relation_equivalent","privacy_assessed","soundness_assessed","implementation_assessed")

def digest(record):
    return hashlib.sha256(encode(record)).hexdigest()

def _canonical(data):
    require(type(data) is bytes and 0<len(data)<=4_000_000,"journal encoding size")
    try: value=json.loads(data)
    except (TypeError,ValueError,UnicodeError):
        require(False,"invalid journal encoding")
    require(encode(value)==data,"noncanonical journal encoding")
    return value

def _profile(source, deployment):
    _fields(source,frozenset("SRCTKABD"))
    for v in source.values():_label(v)
    require(source["D"]==deployment,"profile deployment")
    return VerifierProfile(**source)

def _bool(value):
    require(type(value) is bool,"synthetic boolean required")

def _args(obj, action, deployment):
    """Closed typed input schemas, with no arbitrary method invocation."""
    if action=="record_reference_obligation":
        _fields(obj,frozenset(("transaction_id","obligation_id","receipt_digest")))
        _label(obj["transaction_id"]);_label(obj["obligation_id"]);_hex(obj["receipt_digest"],32)
    elif action=="report_threat":
        _fields(obj,{"impacted"})
        impacted=obj["impacted"]
        require(type(impacted) is list and 1<=len(impacted)<=128,"impacted profiles")
        for p in impacted:_hex(p,32)
        require(len(set(impacted))==len(impacted),"duplicate impacted profile")
    elif action=="start_shadow_verification":
        _fields(obj,{"profile"});_profile(obj["profile"],deployment)
    elif action=="assess_equivalence":
        _fields(obj,set(FLAGS)|{"outcomes"})
        for key in FLAGS:_bool(obj[key])
        require(type(obj["outcomes"]) is dict and len(obj["outcomes"])<=128,"synthetic outcome bound")
        for txid,outcome in obj["outcomes"].items():
            _label(txid);_fields(outcome,{"old_verifier_accepts","new_verifier_accepts"})
            for v in outcome.values():_bool(v)
    elif action=="interrupt_cutover":
        _fields(obj,{"completed_steps"})
        require(type(obj["completed_steps"]) is list and len(obj["completed_steps"])<=128,"interruption steps")
        for step in obj["completed_steps"]:_label(step)
    elif action=="mark_admission_record_unavailable":
        _fields(obj,{"admission_id"});_label(obj["admission_id"])
    else:
        _fields(obj,set())

class DurableVCP:
    """Single SQLite authority boundary. All real effects stay outside this class."""
    def __init__(self,sip):
        self.sip=sip

    def _config(self,config,signature):
        _fields(config,CONFIG)
        require(config["kind"]=="SWD-SIP/vcp-bootstrap/v1","bootstrap domain")
        require(config["deployment"]==self.sip.deployment and config["owner"]==self.sip.owner,"bootstrap context")
        for k in ("instance","migration","recovery"):_label(config[k])
        _fields(config["scopes"],ACTIONS)
        for d in config["scopes"].values():_label(d)
        require(all(config["scopes"][a]==config["migration"] for a in MIGRATION),"migration authority binding")
        require(all(config["scopes"][a]==config["recovery"] for a in RECOVERY),"recovery authority binding")
        _verify(65,self.sip.root,encode(config),signature)
        return _profile(config["initial_profile"],self.sip.deployment)

    def install(self,config,signature):
        """Explicit trusted provisioning; never on automatic service startup."""
        config=_canonical(encode(config))
        self._config(config,signature)
        with self.sip._engine.transaction() as c:
            self.sip._trust(c)
            for d in set(config["scopes"].values()):
                chain=self.sip._chain(c,d)
                cert=_check_chain(chain,self.sip.deployment,self.sip.owner,self.sip.root)
                self.sip._active(c,cert);self.sip._bound_policy(c,cert)
                now=self.sip.clock();_int(now)
                require(cert["not_before"]<=now<cert["expires"],"bootstrap delegated authority expired")
            c.execute("CREATE TABLE vcp_bootstrap(singleton INTEGER PRIMARY KEY CHECK(singleton=1), body BLOB NOT NULL, signature BLOB NOT NULL)")
            c.execute("CREATE TABLE vcp_tip(singleton INTEGER PRIMARY KEY CHECK(singleton=1), sequence INTEGER NOT NULL, head TEXT NOT NULL)")
            c.execute("CREATE TABLE vcp_events(sequence INTEGER PRIMARY KEY, nonce TEXT NOT NULL UNIQUE, record_id TEXT NOT NULL UNIQUE, entry BLOB NOT NULL, entry_digest TEXT NOT NULL)")
            c.execute("INSERT INTO vcp_bootstrap VALUES(1,?,?)",(encode(config),signature))
            c.execute("INSERT INTO vcp_tip VALUES(1,0,?)",(digest(config),))

    def _context(self,config,m,head,sequence,action,args):
        require(action in ACTIONS,"unsupported VCP action")
        _args(args,action,config["deployment"])
        require(len(m.active_profiles)==1,"single authoritative profile")
        candidate=m.candidate_profile_id
        if action=="start_shadow_verification":
            candidate=_profile(args["profile"],config["deployment"]).profile_id
        aid=m.assessment_record_id
        ad=m.admission_records.get(aid) if aid is not None else None
        return dict(kind="SWD-SIP/vcp-decision/v1",deployment=config["deployment"],owner=config["owner"],
            instance=config["instance"],bootstrap=digest(config),head=head,sequence=sequence+1,
            epoch=m.epoch,target_epoch=m.epoch+(action in TARGET_NEXT),state=m.state.value,
            active_profile=next(iter(m.active_profiles)),candidate_profile=candidate or "",
            admission_digest=digest(asdict(ad)) if ad is not None else "",action=action,arguments=args)

    def _signed_context(self,config,m,head,sequence,record,cert,now):
        _fields(record,COMMAND)
        require(record["action"] in ACTIONS,"unsupported action")
        args=record["arguments"];ctx=self._context(config,m,head,sequence,record["action"],args)
        for k in ("sequence","epoch","target_epoch","key_epoch","policy_version","suite","expires"):_int(record[k])
        require(all(record[k]==v for k,v in ctx.items()),"stale or substituted transition context")
        for k in ("record_id","nonce","delegation","policy"):_label(record[k])
        require(record["evidence_digest"]==digest(dict(action=record["action"],record_id=record["record_id"],arguments=args)),
                "signed evidence digest mismatch")
        require(record["delegation"]==config["scopes"][record["action"]],"transition scope")
        require(cert["version"]==2 and all(cert[k]==record[k] for k in CERT_FIELDS)
                and cert["epoch"]==record["key_epoch"],"current/recorded SIP credential binding")
        _int(now)
        require(cert["not_before"]<=now<record["expires"]<=cert["expires"],"decision expired/not yet valid")

    def _apply(self,config,m,record,receipt,previous):
        action=record["action"];a=record["arguments"];rid=record["record_id"];d=record["delegation"]
        before=m._snapshot_open()
        if action=="record_reference_obligation":
            require(type(receipt) is bytes and bool(receipt),"missing SIP reference receipt")
            cmd=verify_historical(receipt,a["receipt_digest"],deployment=self.sip.deployment,
                                  owner=self.sip.owner,owner_public_key=self.sip.root)
            require(cmd["operation"]==a["transaction_id"],"SIP receipt transaction mismatch")
            # Synthetic VCP attribution only; no payment or proof accepted here.
            m.accept_transaction(a["transaction_id"]);m.add_obligation(a["obligation_id"],a["transaction_id"])
        else:
            require(receipt==b"","unexpected receipt")
            if action=="report_threat":m.report_threat(a["impacted"],rid)
            elif action=="contain":m.contain(d,rid)
            elif action=="start_shadow_verification":m.start_shadow_verification(_profile(a["profile"],config["deployment"]),rid)
            elif action=="assess_equivalence":
                m.assess_equivalence(**{k:a[k] for k in FLAGS},authority_id=d,assessment_id=rid,
                    proof_outcomes={k:ProofOutcome(**v) for k,v in a["outcomes"].items()})
            elif action in ("begin_cutover","commit_cutover"):
                # A change in applicable migration policy cannot reuse the prior
                # signed assessment/authorization. Credential rotation under the
                # same policy is permitted only with a fresh signed decision.
                expected="assess_equivalence" if action=="begin_cutover" else "begin_cutover"
                require(previous is not None and previous["action"]==expected,"missing authenticated predecessor")
                require(all(previous[k]==record[k] for k in ("delegation","policy","policy_version","policy_digest")),
                        "migration policy changed: re-assess under current policy")
                if action=="begin_cutover":m.begin_cutover(d,rid)
                else:m.commit_cutover(rid)
            elif action=="interrupt_cutover":m.interrupt_cutover(d,rid,a["completed_steps"])
            elif action=="abort_candidate":m.abort_candidate(d,rid)
            elif action=="finish_recovery":m.finish_recovery(d,rid)
            elif action=="mark_admission_record_unavailable":m.mark_admission_record_unavailable(a["admission_id"])
            else:require(False,"unsupported operation")
        m._check_obligation_preservation(before,m._snapshot_open());m.assert_invariants()
        require(len(m.active_profiles)==1,"single authoritative profile")

    def _load(self,c):
        self.sip._trust(c)
        row=c.execute("SELECT body,signature FROM vcp_bootstrap WHERE singleton=1").fetchone()
        require(row is not None,"VCP not provisioned")
        config=_canonical(row[0]);profile=self._config(config,row[1])
        m=ContinuityModel(profile,config["migration"],config["recovery"])
        head=digest(config);sequence=0;previous=None;last_time=0
        nonces=set();records=set()
        for seq,nonce,rid,body,pin in c.execute("SELECT sequence,nonce,record_id,entry,entry_digest FROM vcp_events ORDER BY sequence"):
            entry=_canonical(body);_fields(entry,ENTRY)
            require(digest(entry)==pin and seq==sequence+1,"journal identity/order")
            record=entry["command"]
            require(type(record) is dict and record.get("nonce")==nonce and record.get("record_id")==rid,"journal record identity")
            require(nonce not in nonces and rid not in records,"journal replay")
            chain=entry["credentials"]
            cert=_check_chain(chain,self.sip.deployment,self.sip.owner,self.sip.root)
            now=entry["accepted_at"];_int(now);require(now>=last_time,"journal clock regression")
            self._signed_context(config,m,head,sequence,record,cert,now)
            _verify(cert["suite"],_hex(cert["public_key"],SUITES[cert["suite"]][1]),encode(record),
                    _hex(entry["signature"],SUITES[cert["suite"]][2]))
            raw=entry["reference_receipt"]
            require(type(raw) is str and len(raw)<=8_000_000 and len(raw)%2==0,"reference receipt encoding")
            receipt=_hex(raw,len(raw)//2)
            self._apply(config,m,record,receipt,previous)
            head=pin;sequence=seq;previous=record;last_time=now
            nonces.add(nonce);records.add(rid)
        require(c.execute("SELECT sequence,head FROM vcp_tip WHERE singleton=1").fetchone()==(sequence,head),
                "journal/checkpoint mismatch")
        return config,m,head,sequence,previous,last_time

    def read(self):
        """Independent ephemeral reconstruction, never a mutable persisted model."""
        with self.sip._engine.transaction() as c:return self._load(c)[1]

    def prepare(self,action,arguments,*,record_id,nonce,delegation,expires):
        """Construct signing bytes from current state; confers no authority."""
        with self.sip._engine.transaction() as c:
            config,m,head,seq,_,_=self._load(c)
            cert=_check_chain(self.sip._chain(c,delegation),self.sip.deployment,self.sip.owner,self.sip.root)
            record=self._context(config,m,head,seq,action,_canonical(encode(arguments)))
            record.update({k:cert[k] for k in ("delegation","policy","policy_version","policy_digest","suite")})
            record.update(key_epoch=cert["epoch"],record_id=record_id,nonce=nonce,expires=expires,
                evidence_digest=digest(dict(action=action,record_id=record_id,arguments=record["arguments"])))
            return record

    def _persist(self,c,sequence,entry):
        record=entry["command"];head=digest(entry)
        c.execute("INSERT INTO vcp_events VALUES(?,?,?,?,?)",(sequence,record["nonce"],record["record_id"],encode(entry),head))
        c.execute("UPDATE vcp_tip SET sequence=?,head=? WHERE singleton=1",(sequence,head))
        return head

    def submit(self,record,signature):
        record=_canonical(encode(record));_fields(record,COMMAND)
        with self.sip._engine.transaction() as c:
            config,m,head,seq,previous,last_time=self._load(c)
            _label(record["delegation"])
            chain=self.sip._chain(c,record["delegation"])
            cert=_check_chain(chain,self.sip.deployment,self.sip.owner,self.sip.root)
            self.sip._active(c,cert);self.sip._bound_policy(c,cert)
            now=self.sip.clock();_int(now);require(now>=last_time,"clock regression")
            self._signed_context(config,m,head,seq,record,cert,now)
            _verify(cert["suite"],_hex(cert["public_key"],SUITES[cert["suite"]][1]),encode(record),signature)
            require(not c.execute("SELECT 1 FROM vcp_events WHERE nonce=? OR record_id=?",(record["nonce"],record["record_id"])).fetchone(),"transition nonce/record replay")
            receipt=b""
            if record["action"]=="record_reference_obligation":
                op=record["arguments"]["transaction_id"]
                row=c.execute("SELECT r.receipt,i.state FROM sip_receipts r JOIN intent i ON i.op=r.operation WHERE r.operation=?",(op,)).fetchone()
                require(row is not None and row[1] in ("R","P","D"),"no unresolved signed SIP reservation")
                receipt=row[0]
            self._apply(config,m,record,receipt,previous)
            entry=dict(command=record,signature=signature.hex(),credentials=chain,accepted_at=now,reference_receipt=receipt.hex())
            # Check the persisted representation is within the read contract.
            _canonical(encode(entry))
            head=self._persist(c,seq+1,entry)
        return head
