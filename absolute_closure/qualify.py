"""New delta tests only. Real package imports; no actual external witness or WAN claim."""
import concurrent.futures, hashlib, io, json, pathlib, platform, secrets, subprocess, sys, tempfile, time, unittest
pkg=pathlib.Path(sys.argv.pop(1)).resolve()
sys.path.insert(0,str(pkg))
import itr_terminal as terminal, itr_finalization as native, itr_witness as witness
assert all(str(pkg) in x.__file__ for x in (terminal,native,witness))
class Probe(unittest.TestCase):
    def test_revoke_idle(self):
        start=time.monotonic()
        with self.assertRaises(terminal.CaptureHeld) as e:
            terminal.capture_bytes([sys.executable,'-c','import time;time.sleep(4)'],io.BytesIO(),lambda b:None,limit=1024,timeout=5,authorized=lambda:time.monotonic()-start<.15)
        self.assertEqual(e.exception.reason,'CAPTURE_AUTHORIZATION_REVOKED')
        self.assertLess(time.monotonic()-start,2.5)
    def test_preflight_denial(self):
        with self.assertRaises(terminal.CaptureHeld):
            terminal.capture_bytes(['/bin/false'],io.BytesIO(),lambda b:None,limit=1,authorized=lambda:False)
    def test_sampled_rss(self):
        code='import time;a=bytearray(48*1024*1024);time.sleep(1.5)'
        with self.assertRaises(terminal.CaptureHeld) as e:
            terminal.capture_bytes([sys.executable,'-c',code],io.BytesIO(),lambda b:None,limit=1024,timeout=3,rss_limit=32*1024*1024)
        self.assertEqual(e.exception.reason,'CAPTURE_RSS_LIMIT')
    def test_reuse_and_fail_closed(self):
        class Response:
            status=200
            def getheader(self,k,d):return d
            def read(self,n):return b'{"ok":true}'
        class Connection:
            def __init__(self):self.closed=0;self.calls=0
            def request(self,*a,**k):self.calls+=1
            def getresponse(self):return Response()
            def close(self):self.closed+=1
        cs=[]
        def make():
            c=Connection();cs.append(c);return c
        with native.Native('fixture-token',make,reuse_reads=True) as n:
            for _ in range(3):self.assertEqual(n.request('GET','/repos/example/test'),{'ok':True})
            with self.assertRaises(native.Held):n.request('POST','/repos/example/test')
        self.assertEqual((len(cs),cs[0].calls,cs[0].closed),(1,3,1))
        with self.assertRaises(native.Held):n.request('GET','/repos/example/test')
    def test_witness_rollback_replay_and_concurrency(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);key=p/'private.pem';pub=p/'public.pem';db=p/'w.db'
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True,timeout=10)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True,timeout=5)
            pin=hashlib.sha256(pub.read_bytes()).hexdigest()
            parent=witness.GENESIS; old=None
            for i in range(101):
                q=witness.request('fixture',parent,1+i//50,secrets.token_hex(32),hashlib.sha256(str(i).encode()).hexdigest())
                r=witness.advance(db,key,q);parent=witness.verify(pub,pin,q,r)
                with self.assertRaises(ValueError):witness.advance(db,key,q)
                if old:
                    with self.assertRaises(ValueError):witness.verify(pub,pin,q,old)
                old=r
            qs=[witness.request('fixture',parent,3,secrets.token_hex(32),secrets.token_hex(32)) for _ in range(8)]
            def attempt(q):
                try:return witness.advance(db,key,q)
                except ValueError:return None
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex: results=list(ex.map(attempt,qs))
            self.assertEqual(sum(x is not None for x in results),1)
            with self.assertRaises(ValueError):witness.verify(pub,'0'*64,q,r)
            print('WITNESS fixture transitions=101 replay_denials=101 stale_signature_denials=100 concurrent_single_winner=1 independent_admin=false')
if __name__=='__main__':
    print(json.dumps(dict(package_sha256=hashlib.sha256(pkg.read_bytes()).hexdigest(),platform=platform.platform(),python=sys.version.split()[0],historical_replay=False)),flush=True)
    unittest.main(verbosity=2)
