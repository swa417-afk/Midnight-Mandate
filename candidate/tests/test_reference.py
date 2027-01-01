import unittest,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'experiments'))
from reference import Engine,Refused
class ReferenceTests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.e=Engine(Path(self.tmp.name)/'db');self.e.init();self.e.setup()
 def a(self,op='a',d='d1',amount=20,**kw):self.e.auth(op,op,d,amount,**kw)
 def test_nonrefund(self):
    self.a(amount=100);self.e.resolve('a','resolver:p');self.e.invariants()
    with self.assertRaises(Refused):self.a('b',amount=1)
 def test_expiry_rollover(self):
    self.a(amount=90);self.e.expire('a',10)
    with self.assertRaises(Refused):self.a('b','d2',20,k=1)
    self.e.invariants()
 def test_isolation(self):
    self.a();self.e.expire('a',10)
    with self.assertRaises(Refused):self.a('b')
    self.a('c','d2');self.e.invariants()
 def test_freeze(self):
    self.a();self.e.freeze('o','o')
    with self.assertRaises(Refused):self.a('b','d2')
    self.e.resolve('a','resolver:p');self.e.invariants()
 def test_report(self):
    self.a();s=self.e.snapshot()
    with self.assertRaises(Refused):self.e.report('a','stranger','bad')
    self.assertEqual(s,self.e.snapshot());self.e.report('a','d1','one');self.e.report('a','o','two');self.e.invariants()
 def test_fee(self):
    self.a(min_receive=18,max_fee=2)
    with self.assertRaises(Refused):self.e.resolve('a','resolver:p',True,'s','d',17,'recipient')
    self.e.resolve('a','resolver:p',True,'s','d',18,'recipient');self.e.invariants()
 def test_locator_reuse(self):
    self.a();self.a('b','d2');self.e.resolve('a','resolver:p',True,'s','d',20,'recipient')
    snap=self.e.snapshot()
    with self.assertRaises(Refused):self.e.resolve('b','resolver:p',True,'s2','d',20,'recipient')
    self.assertEqual(snap,self.e.snapshot())
 def test_rollback(self):
    snap=self.e.snapshot()
    with self.assertRaises(Refused):self.a(inject=True)
    self.assertEqual(snap,self.e.snapshot())
 def test_revocation(self):
    self.e.revoke('d1','o')
    with self.assertRaises(Refused):self.a()
 def test_version(self):
    self.a();self.e.bump('p','o')
    with self.assertRaises(Refused):self.a('b')
    self.a('b',version=2);self.e.invariants()
 def test_invalid_caps(self):
    with self.assertRaises(Refused):self.e.add_scope('bad','o','USDM',10,11,20)
 def test_replay(self):
    self.a()
    with self.assertRaises(Refused):self.a()
 def test_resolver(self):
    self.a()
    with self.assertRaises(Refused):self.e.resolve('a','d1')
if __name__=='__main__':unittest.main()
