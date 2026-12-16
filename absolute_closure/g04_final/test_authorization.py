"""Fresh tests for changed authorization path, not a hard-containment claim."""
import hashlib, io, pathlib, sys, tempfile, threading, time, unittest
from unittest import mock
pkg=pathlib.Path(sys.argv.pop(1)).resolve()
sys.path.insert(0,str(pkg))
import itr_session as session, itr_terminal as terminal, itr_live
from itr_session import out
if str(pkg) not in session.__file__:raise RuntimeError('wrong import')
class Auth(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.cfg={'routes':{'test':'synthetic/private#1'}}
        out.save(self.root/'config.json',self.cfg)
        self.auth={'enabled':True,'id':1,'login':'fixture','enabled_at':1,'fortified':False}
    def write(self,a):out.save(self.root/'live.json',a)
    def check(self,strict=False):return session.capture_authorization(self.root,self.cfg,'test',strict=strict)
    def test_local_absent_and_strict_absent(self):
        self.assertTrue(self.check()());self.assertFalse(self.check(True)())
    def test_disabled_before_launch(self):
        self.write(dict(self.auth,enabled=False));self.assertFalse(self.check()())
    def test_present_null_denied(self):
        self.write(None);self.assertFalse(self.check()())
    def test_revocation(self):
        self.write(self.auth);f=self.check(True);self.assertTrue(f())
        self.write(dict(self.auth,enabled=False));self.assertFalse(f())
    def test_changed_epoch(self):
        self.write(self.auth);f=self.check();self.write(dict(self.auth,enabled_at=2));self.assertFalse(f())
    def test_removed(self):
        self.write(self.auth);f=self.check();(self.root/'live.json').unlink();self.assertFalse(f())
    def test_malformed(self):
        self.write(self.auth);f=self.check();(self.root/'live.json').write_bytes(b'not json');self.assertFalse(f())
    def test_changed_route(self):
        f=self.check();out.save(self.root/'config.json',{'routes':{'test':'other/private#1'}});self.assertFalse(f())
    def test_guard_without_live(self):
        (self.root/'guard.key').touch();self.assertFalse(self.check()())
    def test_guard_change(self):
        self.write(self.auth)
        with mock.patch.object(itr_live,'guarded_key',return_value=b'one') as g:
            f=self.check();self.assertTrue(f());g.return_value=b'two';self.assertFalse(f())
    def test_symlink_denied(self):
        self.write(self.auth);f=self.check();p=self.root/'live.json';p.rename(self.root/'other');p.symlink_to(self.root/'other');self.assertFalse(f())
    def test_actual_capture_revocation(self):
        self.write(self.auth);f=self.check();timers=[]
        def started(_):
            t=threading.Timer(.2,lambda:self.write(dict(self.auth,enabled=False)));t.start();timers.append(t)
        begin=time.monotonic()
        try:
            with self.assertRaises(terminal.CaptureHeld) as e:
                terminal.capture_bytes([sys.executable,'-I','-B','-c','import time;time.sleep(1.5)'],io.BytesIO(),lambda _:None,limit=1024,timeout=4,started=started,authorized=f)
            self.assertEqual(e.exception.reason,'CAPTURE_AUTHORIZATION_REVOKED')
            self.assertIsNone(getattr(e.exception,'cleanup_failure',None))
            self.assertLess(time.monotonic()-begin,4)
        finally:
            for t in timers:t.join()
if __name__=='__main__':unittest.main(verbosity=2)
