"""Local web UI + JSON API (stdlib only). Binds to 127.0.0.1.

  GET  /            single-page UI
  GET  /api/state   full state: scopes (A/C/R/D/O), reservations, attempts,
                    adapter balances/transfers, journal, verification report
  POST /api/<action> JSON body -> MandateApp method (see ACTIONS)
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .app import MandateApp
from .engine import Rejected
from .execution import SimulatedCrash

ACTIONS = {"create_mandate", "propose_service", "authorize", "execute", "reconcile", "resolve_no_effect",
           "settle", "cancel", "expire", "revoke", "advance_clock", "mine", "inject_fault"}


def make_handler(data_dir: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, code, body, ctype="application/json"):
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/":
                return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            if self.path == "/api/state":
                app = MandateApp(data_dir)
                try:
                    return self._send(200, app.state())
                finally:
                    app.close()
            self._send(404, {"error": "not found"})

        def do_POST(self):
            action = self.path.removeprefix("/api/")
            if action not in ACTIONS:
                return self._send(404, {"error": "unknown action"})
            if self.headers.get("Origin") and "127.0.0.1" not in self.headers["Origin"] \
                    and "localhost" not in self.headers["Origin"]:
                return self._send(403, {"error": "cross-origin request refused"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                params = json.loads(self.rfile.read(n) or b"{}")
                app = MandateApp(data_dir)
                try:
                    return self._send(200, {"ok": True, "result": getattr(app, action)(**params)})
                finally:
                    app.close()
            except Rejected as e:
                self._send(200, {"ok": False, "error": e.code, "detail": e.detail})
            except SimulatedCrash as e:
                self._send(200, {"ok": False, "error": "SIMULATED_CRASH", "detail": str(e)})
            except TypeError as e:
                self._send(400, {"ok": False, "error": "BAD_PARAMS", "detail": str(e)})
    return Handler


def serve(data_dir: str, port: int = 8765):
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(data_dir))
    print(f"Midnight Mandate UI: http://127.0.0.1:{port}  (data: {data_dir})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Midnight Mandate</title>
<style>
:root{--bg:#0f1115;--panel:#171a21;--line:#2a2f3a;--tx:#e6e8ee;--mu:#8b93a7;--ok:#4cc38a;--bad:#ef5b5b;--warn:#e5a93d;--ac:#7c8cff}
@media (prefers-color-scheme:light){:root{--bg:#f6f7fa;--panel:#fff;--line:#dfe3ea;--tx:#161922;--mu:#6a7388;--ac:#4a58e0;--ok:#16915c;--bad:#c63a3a;--warn:#b27a10}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.45 system-ui,sans-serif}
header{padding:14px 20px;border-bottom:1px solid var(--line);display:flex;gap:16px;align-items:center;flex-wrap:wrap}
h1{font-size:16px;margin:0}.pill{padding:2px 8px;border-radius:99px;border:1px solid var(--line);color:var(--mu);font-size:12px}
.pill.ok{color:var(--ok);border-color:var(--ok)}.pill.bad{color:var(--bad);border-color:var(--bad)}
main{display:grid;grid-template-columns:340px 1fr;gap:16px;padding:16px 20px}
@media(max-width:900px){main{grid-template-columns:1fr}}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:16px}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mu);margin:0 0 10px}
label{display:block;font-size:12px;color:var(--mu);margin:8px 0 2px}
input,select{width:100%;padding:6px 8px;background:var(--bg);color:var(--tx);border:1px solid var(--line);border-radius:6px}
button{padding:6px 10px;background:var(--ac);color:#fff;border:0;border-radius:6px;cursor:pointer;margin:6px 6px 0 0}
button.sec{background:transparent;color:var(--tx);border:1px solid var(--line)}button.dng{background:var(--bad)}
table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{text-align:left;padding:5px 6px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mu);font-weight:500}.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}
.num{text-align:right;font-variant-numeric:tabular-nums}#msg{min-height:20px;margin:8px 0;font-size:13px}
.err{color:var(--bad)}.good{color:var(--ok)}.row{display:flex;gap:8px}.row>*{flex:1}
.tag{padding:1px 6px;border-radius:4px;background:var(--bg);border:1px solid var(--line)}
details{margin-top:6px}summary{cursor:pointer;color:var(--mu)}pre{white-space:pre-wrap;word-break:break-all;margin:6px 0;font-size:11.5px}
</style></head><body>
<header><h1>Midnight Mandate</h1><span class="pill">simulated adapter &middot; no real funds</span>
<span id="clock" class="pill"></span><span id="chain" class="pill"></span><span id="fault" class="pill"></span>
<span id="ver" class="pill"></span></header>
<main><div>
<section><h2>1 · Mandate &amp; budget</h2>
<label>Owner</label><input id="owner" value="alice">
<label>Agent</label><input id="agent" value="agent-1">
<div class="row"><div><label>Owner cap</label><input id="capo" type="number" value="100"></div>
<div><label>Delegation cap</label><input id="capd" type="number" value="60"></div></div>
<label>Owner funding on the simulated rail</label><input id="fund" type="number" value="100">
<button onclick="act('create_mandate',{owner:v('owner'),agent:v('agent'),cap_owner:n('capo'),cap_policy:n('capo'),cap_delegation:n('capd'),max_tx:n('capo'),fund_owner:n('fund')})">Create mandate</button></section>
<section><h2>2 · Service &amp; payment</h2>
<label>Mandate</label><select id="mandate"></select>
<div class="row"><div><label>Provider</label><input id="prov" value="vendor-1"></div><div><label>Price</label><input id="price" type="number" value="20"></div></div>
<button onclick="svc()">Propose + accept service &amp; authorize</button>
<label>Operation</label><select id="op"></select>
<button onclick="act('execute',{op_id:v('op')})">Execute</button>
<button class="sec" onclick="act('reconcile',{op_id:v('op')})">Reconcile</button>
<button onclick="act('settle',{op_id:v('op')})">Settle</button>
<button class="sec" onclick="act('cancel',{op_id:v('op')})">Cancel</button>
<button class="sec" onclick="act('resolve_no_effect',{op_id:v('op')})">Fence (prove no effect)</button>
<button class="sec" onclick="act('expire',{op_id:v('op')})">Expire</button>
<button class="dng" onclick="act('revoke',{d_id:v('mandate')})">Revoke mandate</button></section>
<section><h2>Environment &amp; fault injection</h2>
<button class="sec" onclick="act('mine',{blocks:2})">Mine 2 blocks (finality)</button>
<button class="sec" onclick="act('advance_clock',{seconds:10})">Clock +10s</button>
<label>Next adapter call fails as…</label>
<select id="flt"><option value="">none</option><option value="drop_response">response dropped after effect applied</option><option value="timeout_before">request lost before reaching ledger</option></select>
<button class="sec" onclick="act('inject_fault',{name:v('flt')})">Arm fault</button>
<label>Crash coordinator at…</label>
<select id="crash"><option value="">no crash</option><option value="after_marker">after dispatch marker</option><option value="after_adapter">after adapter applied</option></select>
<button class="sec" onclick="act('execute',{op_id:v('op'),crash:v('crash')||null})">Execute with crash</button></section>
</div><div>
<div id="msg"></div>
<section><h2>Accounting (A consumed · C settled · R reserved · D disputed · O = R+D)</h2><div id="scopes"></div></section>
<section><h2>Operations &amp; attempts</h2><div id="ops"></div></section>
<section><h2>Simulated rail</h2><div id="rail"></div></section>
<section><h2>Journal <span id="jv" class="pill"></span></h2><div id="journal"></div></section>
<section><h2>Verification</h2><pre id="vr"></pre></section>
</div></main>
<script>
const $=id=>document.getElementById(id),v=id=>$(id).value,n=id=>parseInt($(id).value||'0',10);
const esc=s=>String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
async function post(a,p){const r=await fetch('/api/'+a,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(p)});return r.json()}
async function act(a,p){const r=await post(a,p);const m=$('msg');
 m.innerHTML=r.ok?'<span class="good">'+esc(a)+' ok</span> <span class="mono">'+esc(JSON.stringify(r.result))+'</span>':'<span class="err">'+esc(a)+' refused: '+esc(r.error)+'</span> '+esc(r.detail||'');
 refresh()}
async function svc(){let r=await post('propose_service',{d_id:v('mandate'),provider:v('prov'),price:n('price')});
 if(!r.ok){$('msg').innerHTML='<span class="err">'+esc(r.error)+'</span>';return}
 act('authorize',{d_id:v('mandate'),commitment_id:r.result.commitment_id})}
function table(h,rows){const nm=(rows[0]||[]).map(c=>typeof c==='number');return '<table><tr>'+h.map((x,i)=>'<th'+(nm[i]?' class="num"':'')+'>'+x+'</th>').join('')+'</tr>'+rows.map(r=>'<tr>'+r.map((c,i)=>'<td'+(typeof c==='number'?' class="num"':'')+'>'+c+'</td>').join('')+'</tr>').join('')+'</table>'}
function keep(id,html){const s=$(id);const sel=s.value;s.innerHTML=html;if([...s.options].some(o=>o.value===sel))s.value=sel}
async function refresh(){const s=await (await fetch('/api/state')).json();
 $('clock').textContent='clock '+s.now;$('chain').textContent='rail height '+s.chain_height;
 $('fault').textContent='armed fault: '+(s.pending_fault||'none');
 const ok=s.verification.ok;$('ver').textContent=ok?'verification OK':'verification FAILED';$('ver').className='pill '+(ok?'ok':'bad');
 keep('mandate',s.mandates.map(m=>'<option value="'+m.d_id+'">'+m.d_id+' · '+esc(m.owner)+(m.revoked?' (revoked)':'')+'</option>').join(''));
 keep('op',s.reservations.map(r=>'<option value="'+r.op_id+'">'+r.op_id+' · '+r.amount+' · '+r.status+'</option>').join(''));
 $('scopes').innerHTML=table(['scope','id','period','cap','A','C','R','D','O'],s.scopes.map(x=>[x.scope_type,'<span class="mono">'+esc(x.scope_id)+'</span>',x.period,x.cap,x.A,x.C,x.R,x.D,x.O]));
 const att={};s.executions.forEach(e=>(att[e.op_id]=att[e.op_id]||[]).push(e));
 $('ops').innerHTML=table(['op','amount','status','attempts'],s.reservations.map(r=>[r.op_id,r.amount,'<span class="tag">'+r.status+'</span>',(att[r.op_id]||[]).map(e=>'<span class="mono">'+e.attempt_id+'</span> <span class="tag">'+e.status+'</span>'+(e.locator?' <span class="mono">'+esc(e.locator)+'</span>':'')).join('<br>')||'—']));
 $('rail').innerHTML=table(['account','balance'],Object.entries(s.adapter.balances).map(([k,b])=>[k,b]))+table(['op','from→to','amount','tx','block','state'],s.adapter.transfers.map(t=>[t.op_ref,esc(t.from+'→'+t.to),t.amount,'<span class="mono">'+t.tx_id+'</span>',t.block_height,'<span class="tag">'+t.finality+'</span>']));
 $('jv').textContent=s.verification.journal.events+' events · head '+s.verification.journal.head.slice(0,12);
 $('journal').innerHTML=table(['#','type','t','payload','digest'],s.journal.slice().reverse().map(e=>[e.seq,e.type,e.ts,'<span class="mono">'+esc(JSON.stringify(e.payload))+'</span>','<span class="mono">'+e.digest.slice(0,10)+'</span>']));
 $('vr').textContent=JSON.stringify(s.verification,null,2)}
refresh();setInterval(refresh,4000);
</script></body></html>
"""
