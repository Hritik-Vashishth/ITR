import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import itr_guard as g


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.auth = dict(id=7, login='Owner', enabled_at=100)
        self.dest = 'owner/private#1'; self.routes = {'a':self.dest}
        self.c = dict(id=42, user=dict(id=7,login='owner'), issue_url='https://api.github.com/repos/owner/private/issues/1', body='ITR/REQUEST 2\nlist', created_at='1970-01-01T00:02:00Z', updated_at='1970-01-01T00:02:00Z')
    def test_valid(self): self.assertTrue(g.valid_request(self.c,self.auth,self.dest,121))
    def test_bool_actor(self):
        self.c['user']['id']=True; self.auth['id']=1; self.assertFalse(g.valid_request(self.c,self.auth,self.dest,121))
    def test_malformed_location(self):
        self.c['issue_url']=42; self.assertFalse(g.valid_request(self.c,self.auth,self.dest,121))
    def test_expired_future(self):
        for t in (119,721,float('nan')): self.assertFalse(g.valid_request(self.c,self.auth,self.dest,t))
    def test_exact_grammar(self):
        for b in ('ITR/REQUEST 2\nlist\n','ITR/REQUEST 2\nrun ls','x'*1000):
            self.c['body']=b; self.assertFalse(g.valid_request(self.c,self.auth,self.dest,121))
    def test_snapshot_grammar(self):
        self.c['body']='ITR/REQUEST 2\nsnapshot '+'a'*32; self.assertTrue(g.valid_request(self.c,self.auth,self.dest,121))
    def test_edited(self):
        self.c['updated_at']='1970-01-01T00:02:01Z'; self.assertFalse(g.valid_request(self.c,self.auth,self.dest,121))
    def test_wrong_issue(self): self.assertFalse(g.valid_request(self.c,self.auth,'owner/private#2',121))
    def test_binding(self):
        a=g.binding(self.c,self.dest); self.c['body']='ITR/REQUEST 2\nsnapshot '+'a'*32; self.assertNotEqual(a,g.binding(self.c,self.dest)); self.assertNotEqual(a,g.binding(self.c,'owner/private#2'))
    def test_key_create_read(self):
        k=g.key_at(self.root,True); self.assertEqual(len(k),32); self.assertEqual(k,g.key_at(self.root,True)); self.assertEqual((self.root/'guard.key').stat().st_mode & 0o777,0o600)
    def test_key_permissions(self):
        g.key_at(self.root,True); (self.root/'guard.key').chmod(0o644)
        with self.assertRaises(ValueError): g.key_at(self.root)
    def test_key_symlink(self):
        p=self.root/'other';p.write_bytes(b'x'*32);(self.root/'guard.key').symlink_to(p)
        with self.assertRaises(OSError):g.key_at(self.root)
    def test_key_hardlink(self):
        g.key_at(self.root,True);os.link(self.root/'guard.key',self.root/'other')
        with self.assertRaises(ValueError):g.key_at(self.root)
    def test_missing_key_not_regenerated(self):
        with self.assertRaises(FileNotFoundError):g.key_at(self.root)
    def test_domain_separation(self):
        k=b'x'*32;r=g.seal(k,'policy',{'a':1})
        with self.assertRaises(ValueError):g.open_seal(k,'response',r)
    def test_modified_policy(self):
        k=b'x'*32;r=g.seal(k,'policy',g.policy(self.auth,self.routes));r['value']['id']=8
        with self.assertRaises(ValueError):g.admit_policy(k,r,self.auth,self.routes)
    def test_route_expansion_requires_consent(self):
        k=b'x'*32;r=g.seal(k,'policy',g.policy(self.auth,self.routes)); self.assertEqual(g.admit_policy(k,r,self.auth,self.routes)['destinations'],[self.dest])
        with self.assertRaises(ValueError):g.admit_policy(k,r,self.auth,{**self.routes,'b':'owner/other#1'})
    def test_claim_binds_response(self):
        k=b'x'*32;a=g.response_claim(self.c,self.dest,b'one');r=g.seal(k,'response',a); self.assertEqual(g.open_seal(k,'response',r),a); self.assertNotEqual(a,g.response_claim(self.c,self.dest,b'two'))
    def test_wrong_key(self):
        r=g.seal(b'x'*32,'policy',{});
        with self.assertRaises(ValueError):g.open_seal(b'y'*32,'policy',r)
    def test_strict_json(self):
        for raw in (b'{"a":1,"a":2}',b'{"a":NaN}',b' '*65537):
            with self.assertRaises(ValueError):g.strict(raw)
    def test_bounded_exact(self):self.assertEqual(g.bounded_run([sys.executable,'-c','import sys;sys.stdout.buffer.write(b"abc")'],limit=3),b'abc')
    def test_bounded_stdout(self):
        with self.assertRaises(ValueError):g.bounded_run([sys.executable,'-c','print("x"*10000)'],limit=10)
    def test_bounded_stderr(self):
        with self.assertRaises(ValueError):g.bounded_run([sys.executable,'-c','import sys;sys.stderr.write("x"*10000)'],limit=10)
    def test_bounded_combined(self):
        with self.assertRaises(ValueError):g.bounded_run([sys.executable,'-c','import sys;sys.stdout.write("1234");sys.stderr.write("5678")'],limit=7)
    def test_bounded_timeout(self):
        with self.assertRaises(subprocess.TimeoutExpired):g.bounded_run([sys.executable,'-c','import time;time.sleep(3)'],timeout=.1)
    def test_bounded_nonzero_no_output(self):
        with self.assertRaises(subprocess.CalledProcessError) as e:g.bounded_run([sys.executable,'-c','print("fixture");raise SystemExit(7)'])
        self.assertEqual(e.exception.returncode,7);self.assertIsNone(e.exception.output)


if __name__ == '__main__':unittest.main(verbosity=2)
