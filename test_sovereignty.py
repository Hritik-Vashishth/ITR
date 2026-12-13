import concurrent.futures, hashlib, os, pathlib, subprocess, sys, tempfile, unittest
from itr_sovereignty import Ledger, recover, timed_reads

class Tests(unittest.TestCase):
    def test_recovery_positive(self):
        calls=[]; pauses=[]
        def discover(body):
            calls.append(body)
            if len(calls)==1: raise TimeoutError()
            return [] if len(calls)==2 else [9]
        self.assertEqual(recover('body',discover,lambda _: 'body',pause=pauses.append),('VERIFIED',9))
        self.assertEqual((len(calls),pauses),(3,[.1,.2]))
    def test_negative_recovery(self):
        for ids,read,expected in [([],lambda _:None,'HELD_UNKNOWN'),([1,2],lambda _:None,'HELD_DUPLICATE'),([1],lambda _:'bad','HELD_MISMATCH'),([True],lambda _:None,'HELD_INVALID')]:
            self.assertEqual(recover('body',lambda _:ids,read,pause=lambda _:None),(expected,None))
    def test_retry_bound(self):
        for n in (0,6,True):
            with self.assertRaises(ValueError): recover('x',lambda _:[],lambda _:None,attempts=n)
        calls=[]
        self.assertEqual(recover('x',lambda _:calls.append(1) or [],lambda _:None,pause=lambda _:None),('HELD_UNKNOWN',None)); self.assertEqual(len(calls),3)
    def test_process_crash_and_readback(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'db'; l=Ledger(p); k=l.put('a/b',1,b'payload'); l.close()
            child=subprocess.run([sys.executable,'-B','-c','from itr_sovereignty import Ledger; import os,sys; l=Ledger(sys.argv[1]); assert l.begin(sys.argv[2]); os._exit(73)',str(p),k],cwd=pathlib.Path(__file__).parent,timeout=15)
            self.assertEqual(child.returncode,73); l=Ledger(p); self.assertFalse(l.begin(k))
            with self.assertRaises(ValueError): l.confirm(k,9,b'wrong')
            l.confirm(k,9,b'payload'); l.confirm(k,9,b'payload')
            with self.assertRaises(ValueError): l.confirm(k,10,b'payload')
            self.assertEqual(l.db.execute('SELECT state,receipt FROM q').fetchone(),('VERIFIED',9)); l.close()
    def test_concurrent_claim(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'db'; l=Ledger(p); k=l.put('a/b',1,b'x'); l.close()
            def work(_):
                l=Ledger(p)
                try: return l.begin(l.put('A/B',1,b'x'))
                finally: l.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool: self.assertEqual(sum(pool.map(work,range(32))),1)
            l=Ledger(p); self.assertEqual(l.db.execute('SELECT count(*) FROM q').fetchone()[0],1); l.close()
    def test_route_identity(self):
        with tempfile.TemporaryDirectory() as d:
            l=Ledger(pathlib.Path(d)/'db'); keys={l.put(repo,i,b'x') for repo in ('a/b','a/c') for i in (1,2)}; self.assertEqual(len(keys),4); l.close()
    def test_measurement_keeps_failure(self):
        calls=[]
        def read():
            calls.append(1)
            if len(calls)==2: raise TimeoutError()
        rows=timed_reads(read,3); self.assertEqual([r['status'] for r in rows],['OK','FAILED','OK']); self.assertTrue(all(r['ns']>=0 for r in rows))

if __name__=='__main__': unittest.main(verbosity=2)
