"""SIMULATED evidence guard. MAC models authenticated adapter records, not native proofs.
A qualified-but-lying rail, compromised coordinator, and arbitrary SQL are outside this
local trust model. Source and coordinator are colocated SQLite stores; no network claim.
"""
import hashlib,hmac,json,os
from .errors import Rejected
from .adapter import (FakeLedgerAdapter, request_digest, ADAPTER_ID, ADAPTER_VERSION,
                      CHAIN_INSTANCE, FINALITY_RULE, FINALITY_DEPTH)
from .observations import receipt_digest


def _simulator_policy(environment):
    return {"policy_id": "r04-simulator-v1", "rail_id": "simulator",
            "environment": environment, "adapter_id": ADAPTER_ID,
            "adapter_version": ADAPTER_VERSION, "chain_instance": CHAIN_INSTANCE,
            "finality_rule_id": FINALITY_RULE, "minimum_depth": FINALITY_DEPTH,
            "final_status": "ADAPTER_FINAL", "provisional_status": "PROVISIONAL"}


def bound_policy(conn):
    row = conn.execute("SELECT value FROM meta WHERE key='evidence_policy'").fetchone()
    if row is None:
        raise Rejected("NO_EVIDENCE_POLICY")
    try:
        policy = json.loads(row[0])
        if not isinstance(policy.get("environment"), str) or not policy["environment"]:
            raise ValueError("environment missing")
        if policy != _simulator_policy(policy["environment"]):
            raise ValueError("unrecognized policy")
        return policy
    except (AttributeError, ValueError, TypeError) as exc:
        raise Rejected("INVALID_EVIDENCE_POLICY") from exc


def bind(conn,adapter,profile=None):
    environment = "local-sim" if profile is None else profile.environment
    if not isinstance(adapter, FakeLedgerAdapter) or (profile is not None and
            (profile.rail_id != "simulator" or not profile.simulated)):
        raise Rejected("UNSUPPORTED_EVIDENCE_PROFILE")
    if not isinstance(environment, str) or not environment:
        raise Rejected("INVALID_EVIDENCE_POLICY")
    policy = _simulator_policy(environment)

    db=conn.execute("PRAGMA database_list").fetchone()[2]
    adapter.bind(db)
    sid,key,_=adapter.identity()
    config=json.dumps({"path":os.path.abspath(adapter.path),"store_id":sid,"key_fingerprint":hashlib.sha256(bytes.fromhex(key)).hexdigest()},sort_keys=True)
    conn.execute("BEGIN IMMEDIATE")
    try:
        row=conn.execute("SELECT value FROM meta WHERE key='qualified_rail'").fetchone()
        if row and row[0]!=config:raise Rejected("RAIL_IDENTITY_CHANGED")
        if not row and conn.execute("SELECT 1 FROM executions LIMIT 1").fetchone():raise Rejected("LEGACY_EXECUTIONS_REQUIRE_MIGRATION")
        existing_policy = conn.execute("SELECT value FROM meta WHERE key='evidence_policy'").fetchone()
        if existing_policy is not None and bound_policy(conn) != policy:
            raise Rejected("EVIDENCE_POLICY_CHANGED")
        # Do not pin a different environment over previously bound requests
        # when opening an existing pre-I09 simulator database.
        if existing_policy is None and row:
            for (raw,) in conn.execute("SELECT request_json FROM executions"):
                binding = json.loads(raw).get("rail")
                if binding is not None and binding != {"rail_id": "simulator", "environment": environment}:
                    raise Rejected("EVIDENCE_POLICY_CHANGED")
        conn.execute("INSERT OR IGNORE INTO meta VALUES('qualified_rail',?)",(config,))
        conn.execute("INSERT OR IGNORE INTO meta VALUES('evidence_policy',?)",
                     (json.dumps(policy, sort_keys=True),))
        conn.commit()
    except BaseException:
        conn.rollback();raise

def trusted_rail(conn):
    row=conn.execute("SELECT value FROM meta WHERE key='qualified_rail'").fetchone()
    if not row:raise Rejected("NO_QUALIFIED_RAIL")
    cfg=json.loads(row[0])
    if not os.path.isfile(cfg["path"]):raise Rejected("RAIL_UNAVAILABLE")
    adapter=FakeLedgerAdapter(cfg["path"])
    sid,key,path=adapter.identity()
    if sid!=cfg["store_id"] or hashlib.sha256(bytes.fromhex(key)).hexdigest()!=cfg["key_fingerprint"] or os.path.normcase(path or "")!=os.path.normcase(conn.execute("PRAGMA database_list").fetchone()[2]):
        raise Rejected("RAIL_IDENTITY_CHANGED")
    return adapter,key

def verify_observation(conn,attempt_id,outcome,record):
    if outcome=="UNKNOWN":
        if record is not None:raise Rejected("UNEXPECTED_EVIDENCE")
        return
    try:
        row=conn.execute("SELECT idempotency_key,request_digest,request_json FROM executions WHERE attempt_id=?",(attempt_id,)).fetchone()
        if not row or not isinstance(record,dict):raise Rejected("EVIDENCE_REQUIRED")
        key,dig,raw=row
        req=json.loads(raw)
        if request_digest(req)!=dig:raise Rejected("REQUEST_DIGEST_MISMATCH")
        policy = bound_policy(conn)
        if "rail" in req and req["rail"] != {k: policy[k] for k in ("rail_id", "environment")}:
            raise Rejected("EVIDENCE_PROFILE_MISMATCH")
        adapter,secret=trusted_rail(conn)
        core={k:v for k,v in record.items() if k!="mac"}
        mac=hmac.new(bytes.fromhex(secret),json.dumps(core,sort_keys=True,separators=(",",":")).encode(),hashlib.sha256).hexdigest()
        if not isinstance(record.get("mac"),str) or not hmac.compare_digest(record["mac"],mac):raise Rejected("EVIDENCE_AUTHENTICATION")
        if record.get("idempotency_key")!=key or record.get("request_digest")!=dig or record.get("adapter_id")!=policy["adapter_id"] or record.get("adapter_version")!=policy["adapter_version"]:raise Rejected("EVIDENCE_BINDING")
        # Fresh authoritative lookup: the caller cannot turn a timeout into no-effect.
        current=adapter.query(key)
        if current!=record:raise Rejected("STALE_OR_UNCORROBORATED_EVIDENCE")
        if outcome=="FAILED_NO_EFFECT":
            if record.get("kind")!="FENCED":raise Rejected("NO_EFFECT_REQUIRED")
        elif outcome in ("OBSERVED_PROVISIONAL","OBSERVED_FINAL"):
            wanted=policy["final_status"] if outcome=="OBSERVED_FINAL" else policy["provisional_status"]
            if record.get("kind")!="TRANSFER" or record.get("finality_status")!=wanted or record.get("op_ref")!=req["op_id"] or record.get("principal")!=req["amount"] or record.get("asset")!=req["asset"] or record.get("from")!=req["from"] or record.get("to")!=req["to"]:raise Rejected("RECEIPT_BINDING")
            loc = record.get("locator")
            if not isinstance(loc, dict) or loc.get("chain_instance") != policy["chain_instance"]:
                raise Rejected("CHAIN_MISMATCH")
            if (not isinstance(loc.get("transaction_id"), str) or not loc["transaction_id"]
                    or type(loc.get("output_index")) is not int or loc["output_index"] < 0):
                raise Rejected("INVALID_LOCATOR")
            if record.get("finality_rule_id") != policy["finality_rule_id"]:
                raise Rejected("FINALITY_RULE_MISMATCH")
            height = adapter.height()
            block = record.get("block_height")
            if type(block) is not int or not 0 <= block <= height:
                raise Rejected("INVALID_BLOCK_HEIGHT")
            depth = height - block
            if (depth >= policy["minimum_depth"]) != (outcome == "OBSERVED_FINAL"):
                raise Rejected("FINALITY_DEPTH_MISMATCH")
            return {"policy_id": policy["policy_id"], "rail_id": policy["rail_id"],
                    "environment": policy["environment"], "adapter_id": policy["adapter_id"],
                    "adapter_version": policy["adapter_version"], "chain_instance": policy["chain_instance"],
                    "finality_rule_id": policy["finality_rule_id"], "minimum_depth": policy["minimum_depth"],
                    "observed_depth": depth, "attempt_id": attempt_id, "observation": outcome,
                    "receipt_sha256": receipt_digest(record)}
        else:raise Rejected("BAD_OUTCOME")
    except Rejected:raise
    except (OSError,ValueError,KeyError,TypeError) as exc:raise Rejected("INVALID_EVIDENCE",str(exc)) from exc

def verify_void_attempts(conn,op_id):
    for aid,raw in conn.execute("SELECT attempt_id,receipt_json FROM executions WHERE op_id=? AND status='FAILED_NO_EFFECT'",(op_id,)):
        verify_observation(conn,aid,"FAILED_NO_EFFECT",json.loads(raw) if raw else None)
