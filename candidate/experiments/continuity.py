"""Local SIP reference increment. Not a native ledger verifier or production key service.

Original SWD engineering: Sierra Warren. ML-DSA provided by cryptography/OpenSSL.
The trust root, clock and historical pin must be provisioned by trusted operators.
"""
import hashlib
import json
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from .reference import Engine, Refused, require, MAX

SUITES = {
    44: (mldsa.MLDSA44PublicKey, 1312, 2420),
    65: (mldsa.MLDSA65PublicKey, 1952, 3309),
    87: (mldsa.MLDSA87PublicKey, 2592, 4627),
}
MAX_EPOCH = 64  # finite local experiment bound, not an approved production limit
CREDENTIAL = frozenset("kind version deployment owner root_key_id policy delegation policy_version epoch suite public_key previous_key_id not_before expires nonce".split())
INTENT = frozenset("kind version deployment owner policy delegation policy_version epoch suite operation nonce asset amount period deadline destination min_receive max_fee".split())
CREDENTIAL_V2 = CREDENTIAL | {"policy_snapshot","policy_digest"}
INTENT_V2 = INTENT | {"policy_digest"}
POLICY_FIELDS = frozenset("kind version deployment owner policy delegation policy_version mode agent asset scopes".split())
SCOPE_FIELDS = frozenset("role id owner asset ac ec oc".split())
CERT_ENVELOPE = frozenset(("credential","owner_signature","new_signature","old_signature"))
RECEIPT = frozenset(("kind","version","accepted_at","credentials","intent","intent_signature"))
def encode(record):
    return json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _int(value, low=0, high=MAX):
    require(type(value) is int and low<=value<=high,"integer bounds")
def _label(value):
    require(type(value) is str and 0<len(value)<=256 and value.isascii() and all(33<=ord(c)<=126 for c in value),"identifier encoding")
def _hex(value, size):
    require(type(value) is str and len(value)==size*2 and all(x in "0123456789abcdef" for x in value),"hex encoding")
    return bytes.fromhex(value)
def _fields(record, fields):
    require(type(record) is dict and record.keys()==fields,"closed record schema")

def key_id(suite, raw):
    _int(suite); require(suite in SUITES,"unsupported suite")
    require(type(raw) is bytes and len(raw)==SUITES[suite][1],"public key length")
    return hashlib.sha256(encode({"kind":"SWD-SIP/reference-key/v1","suite":suite,"key":raw.hex()})).hexdigest()

def _verify(suite,raw,payload,signature):
    key_id(suite,raw)
    cls,_,size=SUITES[suite]
    require(type(signature) is bytes and len(signature)==size,"signature encoding")
    try:
        cls.from_public_bytes(raw).verify(signature,payload)
    except (InvalidSignature, ValueError) as exc:
        raise Refused("signature rejected") from exc
    # Unexpected provider errors propagate, causing transaction rollback.

def _versioned(record, v1, v2):
    require(type(record) is dict and type(record.get("version")) is int and record["version"] in (1,2),"record version")
    _fields(record,v1 if record["version"]==1 else v2)

def policy_digest(snapshot):
    """Digest of the exact owner/delegation policy and static cap configuration."""
    _fields(snapshot,POLICY_FIELDS)
    require(snapshot["kind"]=="SWD-SIP/reference-policy" and type(snapshot["version"]) is int and snapshot["version"]==1,"policy domain")
    for f in ("deployment","owner","policy","delegation","agent"):_label(snapshot[f])
    _int(snapshot["policy_version"],1)
    require(snapshot["mode"] in ("delegation","policy") and snapshot["asset"]=="USDM","policy mode/asset")
    require(len({snapshot["owner"],snapshot["policy"],snapshot["delegation"]})==3,"scope identity alias")
    scopes=snapshot["scopes"]
    require(type(scopes) is list and len(scopes)==3,"scope hierarchy")
    for role,scope in zip(("owner","policy","delegation"),scopes):
        _fields(scope,SCOPE_FIELDS)
        require(scope["role"]==role and scope["id"]==snapshot[role] and scope["owner"]==snapshot["owner"] and scope["asset"]==snapshot["asset"],"scope binding")
        for f in ("ac","ec","oc"):_int(scope[f])
        require(scope["ec"]<=scope["ac"],"scope cap bounds")
    return hashlib.sha256(encode(snapshot)).hexdigest()

def _policy_binding(record):
    snapshot=record["policy_snapshot"]
    require(record["policy_digest"]==policy_digest(snapshot),"signed policy digest")
    require(all(snapshot[k]==record[k] for k in ("deployment","owner","policy","delegation","policy_version")),"signed policy scope")

def _credential(record, deployment, owner, root):
    _versioned(record,CREDENTIAL,CREDENTIAL_V2)
    require(record["kind"]=="credential","credential domain")
    for f in ("deployment","owner","policy","delegation","nonce"):_label(record[f])
    require(record["deployment"]==deployment and record["owner"]==owner and record["root_key_id"]==key_id(65,root),"trusted deployment/owner")
    for f in ("policy_version","epoch","suite"):_int(record[f],1)
    require(record["epoch"]<=MAX_EPOCH and record["suite"] in SUITES,"unsupported epoch/suite")
    for f in ("not_before","expires"):_int(record[f])
    require(record["not_before"]<record["expires"],"credential validity")
    if record["version"]==2:_policy_binding(record)
    raw=_hex(record["public_key"],SUITES[record["suite"]][1])
    if record["version"]==2:require(key_id(record["suite"],raw)!=key_id(65,root),"root key must not be delegate key")
    if record["epoch"]==1:require(record["previous_key_id"]=="","initial credential")
    else:_hex(record["previous_key_id"],32)
    return raw

def _check_chain(chain,deployment,owner,root):
    require(type(chain) is list and 1<=len(chain)<=MAX_EPOCH,"credential chain length")
    prior=None
    nonces=set(); key_ids=set()
    for i,env in enumerate(chain,1):
        _fields(env,CERT_ENVELOPE)
        row=env["credential"];raw=_credential(row,deployment,owner,root)
        require(row["epoch"]==i and row["nonce"] not in nonces,"credential sequence/replay")
        nonces.add(row["nonce"])
        identity=key_id(row["suite"],raw)
        require(identity not in key_ids,"retired key reuse")
        key_ids.add(identity)
        payload=encode(row)
        _verify(65,root,payload,_hex(env["owner_signature"],SUITES[65][2]))
        _verify(row["suite"],raw,payload,_hex(env["new_signature"],SUITES[row["suite"]][2]))
        if prior is None:require(env["old_signature"]=="","unexpected prior signature")
        else:
            oldraw=_hex(prior["public_key"],SUITES[prior["suite"]][1])
            require(row["previous_key_id"]==key_id(prior["suite"],oldraw),"predecessor key")
            require(row["version"]>=prior["version"] and row["suite"]>=prior["suite"] and row["policy_version"]>=prior["policy_version"] and all(row[k]==prior[k] for k in ("policy","delegation")),"transition downgrade/scope")
            if row["version"]==prior["version"]==2 and row["policy_digest"]!=prior["policy_digest"]:
                require(row["policy_version"]>prior["policy_version"],"policy change requires new version")
            require(key_id(row["suite"],raw)!=key_id(prior["suite"],oldraw),"rotation requires new key")
            _verify(prior["suite"],oldraw,payload,_hex(env["old_signature"],SUITES[prior["suite"]][2]))
        prior=row
    return prior

def _intent(cmd,cert,now):
    _versioned(cmd,INTENT,INTENT_V2)
    require(cmd["kind"]=="intent" and cmd["version"]==cert["version"],"intent domain")
    for f in ("deployment","owner","policy","delegation","operation","nonce","asset","destination"):_label(cmd[f])
    for f in ("policy_version","epoch","suite","amount","min_receive"):_int(cmd[f],1)
    for f in ("period","deadline","max_fee"):_int(cmd[f])
    require(all(cmd[k]==cert[k] for k in ("deployment","owner","policy","delegation","policy_version","epoch","suite")),"credential binding")
    if cmd["version"]==2:
        require(cmd["policy_digest"]==cert["policy_digest"],"intent policy digest")
        require(all(cmd["amount"]<=min(scope["ac"],scope["ec"],scope["oc"]) for scope in cert["policy_snapshot"]["scopes"]),"signed static cap")
    require(cmd["asset"]=="USDM" and cmd["min_receive"]<=cmd["amount"] and cmd["max_fee"]<=cmd["amount"],"asset/fee bounds")
    _int(now)
    require(cert["not_before"]<=now<cert["expires"] and now<cmd["deadline"]<=cert["expires"],"expired/not yet valid")
    return _hex(cert["public_key"],SUITES[cert["suite"]][1])

def verify_historical(receipt, trusted_pin, *, deployment, owner, owner_public_key):
    """Validate exact externally pinned receipt, not current authority or trusted time.

    The pin must come from independent trusted pre-compromise retention. A hash supplied
    by the receipt presenter is not a trust anchor. This function cannot validate when
    or where a pin was retained, nor establish external settlement.
    """
    _hex(trusted_pin,32)
    require(type(receipt) is bytes and 0<len(receipt)<=4_000_000,"receipt size")
    require(hashlib.sha256(receipt).hexdigest()==trusted_pin,"historical pin mismatch")
    try: record=json.loads(receipt)
    except (ValueError,UnicodeError) as exc: raise Refused("receipt encoding") from exc
    _fields(record,RECEIPT)
    require(encode(record)==receipt and record["kind"]=="SWD-SIP/accepted-reference-intent" and type(record["version"]) is int and record["version"] in (1,2),"noncanonical receipt")
    cert=_check_chain(record["credentials"],deployment,owner,owner_public_key)
    cmd=record["intent"];raw=_intent(cmd,cert,record["accepted_at"])
    require(record["version"]==cmd["version"],"receipt version")
    _verify(cert["suite"],raw,encode(cmd),_hex(record["intent_signature"],SUITES[cert["suite"]][2]))
    return dict(cmd)

@dataclass(frozen=True)
class AdmissionResult:
    """Only admitted carries a newly committed receipt. Never dispatch on duplicate."""
    status: str
    receipt: bytes | None = None

class AuthenticatedSIP:
    """Explicit authenticated admission facade. Original Engine remains a fixture API."""
    def __init__(self,path,deployment,owner,owner_public_key,clock,period_for):
        _label(deployment);_label(owner);key_id(65,owner_public_key)
        self._engine=Engine(path)
        self.deployment=deployment;self.owner=owner;self.root=owner_public_key;self.clock=clock;self.period_for=period_for
    def install(self):
        """Trusted one-time local provisioning on existing R01 owner/accounting fixture."""
        with self._engine.transaction() as c:
            require(c.execute("SELECT 1 FROM owner WHERE id=?",(self.owner,)).fetchone() is not None,"owner not provisioned")
            c.execute("CREATE TABLE sip_trust (singleton INTEGER PRIMARY KEY CHECK(singleton=1), deployment TEXT NOT NULL, owner TEXT NOT NULL, root_key_id TEXT NOT NULL)")
            c.execute("INSERT INTO sip_trust VALUES(1,?,?,?)",(self.deployment,self.owner,key_id(65,self.root)))
            c.execute("CREATE TABLE sip_credentials (delegation TEXT NOT NULL, epoch INTEGER NOT NULL, nonce TEXT NOT NULL UNIQUE, envelope BLOB NOT NULL, PRIMARY KEY(delegation,epoch))")
            c.execute("CREATE TABLE sip_receipts (operation TEXT PRIMARY KEY REFERENCES intent(op), receipt BLOB NOT NULL)")
    def _trust(self,c):
        require(c.execute("SELECT deployment,owner,root_key_id FROM sip_trust WHERE singleton=1").fetchone()==(self.deployment,self.owner,key_id(65,self.root)),"trust provisioning mismatch")
    def _active(self,c,cert):
        row=c.execute("SELECT p.owner,p.id,p.version,p.frozen,d.revoked,o.frozen FROM delegation d JOIN policy p ON p.id=d.policy JOIN owner o ON o.id=p.owner WHERE d.id=?",(cert["delegation"],)).fetchone()
        require(row==(self.owner,cert["policy"],cert["policy_version"],0,0,0),"inactive authority")
    def _snapshot(self,c,policy,delegation):
        row=c.execute("SELECT p.owner,p.version,p.mode,d.agent FROM policy p JOIN delegation d ON d.policy=p.id WHERE p.id=? AND d.id=?",(policy,delegation)).fetchone()
        require(row is not None and row[0]==self.owner,"policy scope")
        snapshot=dict(kind="SWD-SIP/reference-policy",version=1,deployment=self.deployment,owner=self.owner,policy=policy,delegation=delegation,policy_version=row[1],mode=row[2],agent=row[3],asset="USDM",scopes=[])
        for role,identity in (("owner",self.owner),("policy",policy),("delegation",delegation)):
            scope=c.execute("SELECT owner,asset,ac,ec,oc FROM scope WHERE id=?",(identity,)).fetchone()
            require(scope is not None,"missing accounting scope")
            snapshot["scopes"].append(dict(role=role,id=identity,owner=scope[0],asset=scope[1],ac=scope[2],ec=scope[3],oc=scope[4]))
        policy_digest(snapshot)
        return snapshot
    def policy_snapshot(self,policy,delegation):
        """Return the exact static configuration for owner review/signing, not approval."""
        _label(policy);_label(delegation)
        with self._engine.transaction() as c:
            self._trust(c)
            return self._snapshot(c,policy,delegation)
    def _bound_policy(self,c,record):
        require(record["version"]==2,"legacy credential is historical only")
        live=self._snapshot(c,record["policy"],record["delegation"])
        require(encode(live)==encode(record["policy_snapshot"]),"live policy differs from signed policy")
        # R01 has one mutable cap set across all accounting periods, not a
        # versioned cap ledger. Refuse incompatible changes; never erase history.
        for scope in live["scopes"]:
            (outstanding,)=c.execute("SELECT o FROM scope WHERE id=?",(scope["id"],)).fetchone()
            _int(outstanding,0,scope["oc"])
            held=0
            for a,confirmed,reserved,disputed in c.execute("SELECT a,c,r,d FROM period WHERE scope=?",(scope["id"],)):
                for counter in (a,confirmed,reserved,disputed):_int(counter)
                require(confirmed+reserved+disputed<=a<=scope["ac"] and confirmed+reserved+disputed<=scope["ec"],"policy conflicts with retained accounting")
                held+=reserved+disputed
            require(held==outstanding,"outstanding accounting mismatch")
    def _chain(self,c,d):
        return [json.loads(row[0]) for row in c.execute("SELECT envelope FROM sip_credentials WHERE delegation=? ORDER BY epoch",(d,))]
    def transition(self,record,owner_signature,new_signature,old_signature=b""):
        # Copy caller-owned mutable dictionary into the immutable request boundary.
        _fields(record,CREDENTIAL_V2)
        _credential(record,self.deployment,self.owner,self.root)
        record=json.loads(encode(record))
        _credential(record,self.deployment,self.owner,self.root)
        require(all(type(x) is bytes for x in (owner_signature,new_signature,old_signature)),"signature type")
        envelope=dict(credential=record,owner_signature=owner_signature.hex(),new_signature=new_signature.hex(),old_signature=old_signature.hex())
        with self._engine.transaction() as c:
            self._trust(c);self._active(c,record);self._bound_policy(c,record)
            now=self.clock();_int(now)
            require(record["not_before"]<=now<record["expires"],"credential expired/not yet valid")
            chain=self._chain(c,record["delegation"])
            if chain:
                prior=chain[-1]["credential"]
                require(prior["not_before"]<=now<prior["expires"],"expired predecessor; recovery not supported")
            require(not c.execute("SELECT 1 FROM sip_credentials WHERE nonce=?",(record["nonce"],)).fetchone(),"credential replay")
            _check_chain(chain+[envelope],self.deployment,self.owner,self.root)
            c.execute("INSERT INTO sip_credentials VALUES(?,?,?,?)",(record["delegation"],record["epoch"],record["nonce"],encode(envelope)))
    def authorize(self,cmd,signature):
        """Original strict replay-rejecting interface, retained for compatibility."""
        return self._admit(cmd,signature,idempotent=False).receipt

    def admit(self,cmd,signature):
        """Idempotent admission; duplicate/conflict/replay never convey new authority.

        As in the single-authority experiment, check current authority and expiry before
        duplicate classification. Invalid requests still raise Refused. This is not a
        downstream dispatch, execution, or settlement guarantee.
        """
        return self._admit(cmd,signature,idempotent=True)

    def _existing_admission(self,c,cmd,nf,chain,raw):
        row=c.execute("SELECT nf,owner,policy,delegation,asset,amount,k,deadline,destination,min_receive,max_fee FROM intent WHERE op=?",(cmd["operation"],)).fetchone()
        if row is not None:
            prior=c.execute("SELECT receipt FROM sip_receipts WHERE operation=?",(cmd["operation"],)).fetchone()
            # Old unsigned reference reservations must not acquire authenticated status.
            if prior is None:return AdmissionResult("conflict")
            try:record=json.loads(prior[0])
            except (ValueError,UnicodeError,TypeError) as exc:raise Refused("stored receipt malformed") from exc
            _fields(record,RECEIPT)
            require(type(prior[0]) is bytes and encode(record)==prior[0] and record["kind"]=="SWD-SIP/accepted-reference-intent","stored receipt malformed")
            if encode(record["intent"])!=encode(cmd):return AdmissionResult("conflict")
            expected=(nf,cmd["owner"],cmd["policy"],cmd["delegation"],cmd["asset"],cmd["amount"],cmd["period"],cmd["deadline"],cmd["destination"],cmd["min_receive"],cmd["max_fee"])
            require(row==expected and type(record["version"]) is int and record["version"]==2 and encode(record["credentials"])==encode(chain),"stored receipt/accounting binding mismatch")
            # Recheck original recorded signature and validity at original recorded time.
            # This does not turn a database receipt into an independent historical anchor.
            cert=chain[-1]["credential"]
            _intent(record["intent"],cert,record["accepted_at"])
            _verify(cert["suite"],raw,encode(cmd),_hex(record["intent_signature"],SUITES[cert["suite"]][2]))
            return AdmissionResult("duplicate")
        if c.execute("SELECT 1 FROM intent WHERE nf=?",(nf,)).fetchone():return AdmissionResult("replay")
        return None

    def _admit(self,cmd,signature,*,idempotent):
        _fields(cmd,INTENT_V2);cmd=dict(cmd);_label(cmd["delegation"])
        with self._engine.transaction() as c:
            self._trust(c)
            chain=self._chain(c,cmd["delegation"])
            cert=_check_chain(chain,self.deployment,self.owner,self.root)
            self._active(c,cert);self._bound_policy(c,cert)
            now=self.clock()
            raw=_intent(cmd,cert,now)
            period=self.period_for(now);_int(period)
            require(cmd["period"]==period,"trusted accounting period")
            _verify(cert["suite"],raw,encode(cmd),signature)
            nf=hashlib.sha256(encode({"kind":"SWD-SIP/reference-nullifier/v1","deployment":self.deployment,"delegation":cmd["delegation"],"nonce":cmd["nonce"]})).hexdigest()
            if idempotent:
                previous=self._existing_admission(c,cmd,nf,chain,raw)
                if previous is not None:return previous
            self._engine._auth(c,cmd["operation"],nf,cmd["delegation"],cmd["amount"],cmd["period"],now,cmd["deadline"],cmd["policy_version"],cmd["destination"],cmd["min_receive"],cmd["max_fee"])
            receipt=encode(dict(kind="SWD-SIP/accepted-reference-intent",version=2,accepted_at=now,credentials=chain,intent=cmd,intent_signature=signature.hex()))
            c.execute("INSERT INTO sip_receipts VALUES(?,?)",(cmd["operation"],receipt))
        return AdmissionResult("admitted",receipt)
    def receipt(self,operation):
        _label(operation)
        with self._engine.transaction() as c:
            self._trust(c)
            row=c.execute("SELECT receipt FROM sip_receipts WHERE operation=?",(operation,)).fetchone()
            require(row is not None,"unknown authenticated receipt")
            return bytes(row[0])
