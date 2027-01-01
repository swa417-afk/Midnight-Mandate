"""Local reference experiment. Every worker uses an independent SQLite connection."""
import json,tempfile,time,sys,platform
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from reference import Engine,Refused

def scenario(name, amounts, delegations, setup=None, before=None, **kw):
    with tempfile.TemporaryDirectory() as tmp:
        e=Engine(Path(tmp)/'test.db');e.init();e.setup()
        if setup:setup(e)
        if before:before(e)
        b=Barrier(len(amounts)); start=time.perf_counter()
        def worker(i):
            b.wait()
            try:e.auth(f'op{i}',f'nf{i}',delegations[i],amounts[i],**kw);return 'accepted'
            except Refused as x:return str(x)
        with ThreadPoolExecutor(max_workers=len(amounts)) as pool: results=list(pool.map(worker,range(len(amounts))))
        e.invariants();snap=e.snapshot();return {'name':name,'requests':len(amounts),'accepted':results.count('accepted'),'refused':len(amounts)-results.count('accepted'),'elapsed_ms':round((time.perf_counter()-start)*1000,2),'outcomes':{x:results.count(x) for x in sorted(set(results))},'period_rows':snap['period'],'invariants':'pass'}

def main():
    res=[scenario('E01-A: 70+60', [70,60], ['d1','d1']),scenario('E01-A: exact 40+60',[40,60],['d1','d1']),scenario('E01-B: sibling 70+60',[70,60],['d1','d2']),scenario('E01-C: shared owner',[70,60],['d1','d3'],lambda e:e.setup(policy='p2',delegations=('d3',))),scenario('E01-D: independent owners',[70,60],['d1','d3'],lambda e:e.setup(owner='o2',policy='p2',delegations=('d3',))),scenario('E01-I: 100 requests of 2',[2]*100,['d1']*100),scenario('rollback',[10],['d1'],inject=True)]
    expected=[1,2,1,1,2,50,0]
    assert [r['accepted'] for r in res]==expected
    output={'classification':'SQLite reference model only; no Compact, ZK proofs, DUST, chain or external settlement validation','python':sys.version,'sqlite':__import__('sqlite3').sqlite_version,'platform':platform.platform(),'results':res}
    print(json.dumps(output,indent=2))
if __name__=='__main__':main()
