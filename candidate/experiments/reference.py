"""SWD SIP reference accounting model; SQLite serialization, not Midnight execution."""
import sqlite3
from contextlib import contextmanager

MAX = 2**63 - 1
class Refused(Exception): pass

def require(condition, reason):
    if not condition: raise Refused(reason)

class Engine:
    def __init__(self, path): self.path = str(path)
    @contextmanager
    def transaction(self):
        c=sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            c.execute('BEGIN IMMEDIATE')
            yield c
            c.commit()
        except BaseException:
            c.rollback(); raise
        finally: c.close()
    def init(self):
        with self.transaction() as c:
            for sql in [
                'CREATE TABLE scope (id TEXT PRIMARY KEY, owner TEXT, asset TEXT, ac INTEGER, ec INTEGER, oc INTEGER, o INTEGER DEFAULT 0)',
                'CREATE TABLE period (scope TEXT, k INTEGER, a INTEGER DEFAULT 0, c INTEGER DEFAULT 0, r INTEGER DEFAULT 0, d INTEGER DEFAULT 0, PRIMARY KEY(scope,k))',
                'CREATE TABLE policy (id TEXT PRIMARY KEY, owner TEXT, version INTEGER, mode TEXT, frozen INTEGER DEFAULT 0)',
                'CREATE TABLE delegation (id TEXT PRIMARY KEY, policy TEXT, agent TEXT, revoked INTEGER DEFAULT 0)',
                'CREATE TABLE owner (id TEXT PRIMARY KEY, frozen INTEGER DEFAULT 0)',
                'CREATE TABLE intent (op TEXT PRIMARY KEY, nf TEXT UNIQUE, owner TEXT, policy TEXT, delegation TEXT, asset TEXT, amount INTEGER, state TEXT, k INTEGER, deadline INTEGER, version INTEGER DEFAULT 0, report TEXT, destination TEXT, min_receive INTEGER, max_fee INTEGER)',
                'CREATE TABLE locator (id TEXT PRIMARY KEY, op TEXT)',
                'CREATE TABLE event (id INTEGER PRIMARY KEY, kind TEXT, subject TEXT, detail TEXT)']:
                c.execute(sql)
    def add_scope(self, scope, owner, asset, ac, ec, oc):
        require(all(type(v) is int and 0<=v<=MAX for v in (ac,ec,oc)) and ec<=ac,'caps')
        with self.transaction() as c: c.execute('INSERT INTO scope(id,owner,asset,ac,ec,oc) VALUES(?,?,?,?,?,?)',(scope,owner,asset,ac,ec,oc))
    def setup(self, owner='o', policy='p', delegations=('d1','d2'), caps=(100,100,100), mode='delegation'):
        require(mode in ('delegation','policy'),'reference mode')
        with self.transaction() as c:
            c.execute('INSERT OR IGNORE INTO owner(id) VALUES(?)',(owner,))
            c.execute('INSERT INTO policy(id,owner,version,mode) VALUES(?,?,1,?)',(policy,owner,mode))
            for d in delegations:c.execute('INSERT INTO delegation(id,policy,agent) VALUES(?,?,?)',(d,policy,d))
        for s in (owner,policy,*delegations):
            try:self.add_scope(s,owner,'USDM',*caps)
            except sqlite3.IntegrityError: pass
    def auth(self, op, nf, d, amount, k=0, now=0, deadline=10, version=1, destination='recipient', min_receive=None, max_fee=0, inject=False):
        with self.transaction() as c:
            self._auth(c,op,nf,d,amount,k,now,deadline,version,destination,min_receive,max_fee,inject)
    def _auth(self,c,op,nf,d,amount,k,now,deadline,version,destination,min_receive,max_fee,inject=False):
        require(type(amount) is int and 0<amount<=MAX and type(k) is int and k>=0 and now<deadline,'bounds')
        min_receive=amount if min_receive is None else min_receive
        require(0<min_receive<=amount and 0<=max_fee<=amount,'fee bounds')
        row=c.execute('SELECT p.id,p.owner,p.version,p.mode,p.frozen,d.revoked,o.frozen FROM delegation d JOIN policy p ON p.id=d.policy JOIN owner o ON o.id=p.owner WHERE d.id=?',(d,)).fetchone()
        require(row is not None,'delegation'); p,o,v,mode,pf,rev,of=row
        require(not (pf or rev or of) and v==version,'inactive authority')
        key,val=('delegation',d) if mode=='delegation' else ('policy',p)
        require(not c.execute(f"SELECT 1 FROM intent WHERE {key}=? AND state='D' LIMIT 1",(val,)).fetchone(),'reconciliation')
        require(not c.execute('SELECT 1 FROM intent WHERE op=? OR nf=?',(op,nf)).fetchone(),'replay')
        for s in (o,p,d):
            ac,ec,oc,out=c.execute('SELECT ac,ec,oc,o FROM scope WHERE id=?',(s,)).fetchone()
            c.execute('INSERT OR IGNORE INTO period(scope,k) VALUES(?,?)',(s,k))
            a,confirmed,r,disputed=c.execute('SELECT a,c,r,d FROM period WHERE scope=? AND k=?',(s,k)).fetchone()
            require(a+amount<=ac and confirmed+r+disputed+amount<=ec and out+amount<=oc,'cap')
            c.execute('UPDATE period SET a=a+?,r=r+? WHERE scope=? AND k=?',(amount,amount,s,k))
            c.execute('UPDATE scope SET o=o+? WHERE id=?',(amount,s))
        if inject: raise Refused('injected rollback')
        c.execute('INSERT INTO intent(op,nf,owner,policy,delegation,asset,amount,state,k,deadline,destination,min_receive,max_fee) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(op,nf,o,p,d,'USDM',amount,'R',k,deadline,destination,min_receive,max_fee))
        c.execute('INSERT INTO event(kind,subject,detail) VALUES(?,?,?)',('auth',op,str(amount)))
    def report(self, op, actor, digest):
        with self.transaction() as c:
            o,p,d,old,state=c.execute('SELECT owner,policy,delegation,report,state FROM intent WHERE op=?',(op,)).fetchone()
            require(actor in (o,d,'resolver:'+p),'report authority'); require(state in ('R','P','D'),'terminal')
            if old is not None and old!=digest: self._dispute(c,op)
            elif state=='R': c.execute("UPDATE intent SET state='P',report=?,version=version+1 WHERE op=?",(digest,op))
            c.execute('INSERT INTO event(kind,subject,detail) VALUES(?,?,?)',('report',op,digest))
    def _dispute(self,c,op):
        o,p,d,a,k,state=c.execute('SELECT owner,policy,delegation,amount,k,state FROM intent WHERE op=?',(op,)).fetchone()
        if state=='D': return
        require(state in ('R','P'),'terminal')
        for s in (o,p,d):c.execute('UPDATE period SET r=r-?,d=d+? WHERE scope=? AND k=?',(a,a,s,k))
        c.execute("UPDATE intent SET state='D',version=version+1 WHERE op=?",(op,))
    def expire(self,op,now):
        with self.transaction() as c:
            require(now>=c.execute('SELECT deadline FROM intent WHERE op=?',(op,)).fetchone()[0],'not expired');self._dispute(c,op)
    def resolve(self,op,actor,settled=False,source=None,dest=None,received=None,recipient=None,expected_version=0):
        with self.transaction() as c:
            o,p,d,a,k,state,v,recipient_expected,mn,fee=c.execute('SELECT owner,policy,delegation,amount,k,state,version,destination,min_receive,max_fee FROM intent WHERE op=?',(op,)).fetchone()
            require(actor=='resolver:'+p and state in ('R','P','D') and v==expected_version,'resolution authority/state')
            if settled:
                require(source and dest and source!=dest and type(received) is int and mn<=received<=a and a-received<=fee and recipient==recipient_expected,'evidence mismatch')
                for loc in (source,dest):
                    require(not c.execute('SELECT 1 FROM locator WHERE id=?',(loc,)).fetchone(),'locator replay');c.execute('INSERT INTO locator VALUES(?,?)',(loc,op))
            col='d' if state=='D' else 'r'
            for s in (o,p,d):
                c.execute(f'UPDATE period SET {col}={col}-?,c=c+? WHERE scope=? AND k=?',(a,a if settled else 0,s,k));c.execute('UPDATE scope SET o=o-? WHERE id=?',(a,s))
            c.execute('UPDATE intent SET state=?,version=version+1 WHERE op=?',('C' if settled else 'X',op))
    def freeze(self,owner,actor):
        require(owner==actor,'owner');
        with self.transaction() as c:c.execute('UPDATE owner SET frozen=1 WHERE id=?',(owner,))
    def revoke(self,d,actor):
        with self.transaction() as c:
            o=c.execute('SELECT p.owner FROM policy p JOIN delegation d ON d.policy=p.id WHERE d.id=?',(d,)).fetchone()[0];require(actor==o,'owner');c.execute('UPDATE delegation SET revoked=1 WHERE id=?',(d,))
    def bump(self,p,actor):
        with self.transaction() as c:
            require(actor==c.execute('SELECT owner FROM policy WHERE id=?',(p,)).fetchone()[0],'owner');c.execute('UPDATE policy SET version=version+1 WHERE id=?',(p,))
    def snapshot(self):
        with self.transaction() as c:
            return {t:c.execute(f'SELECT * FROM {t} ORDER BY 1,2').fetchall() for t in ('scope','period','intent','locator','event')}
    def invariants(self):
        with self.transaction() as c:
            for s,ac,ec,oc,out in c.execute('SELECT id,ac,ec,oc,o FROM scope'):
                rows=c.execute('SELECT a,c,r,d FROM period WHERE scope=?',(s,)).fetchall()
                assert 0<=out<=oc and out==sum(r+d for a,x,r,d in rows)
                for a,x,r,d in rows:assert min(a,x,r,d)>=0 and x+r+d<=a<=ac and x+r+d<=ec
