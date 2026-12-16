"""Fresh delta tests. Synthetic custody only; no actual independent admin claim."""
import contextlib, concurrent.futures, gc, hashlib, io, json, pathlib, secrets, subprocess, sys, tempfile, unittest, warnings, sqlite3
import itr_external_witness as w
import itr_witnessed_native as n
import itr_witness as old
class Probe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.base=pathlib.Path(cls.tmp.name)
        cls.key=cls.base/'old.pem';cls.new=cls.base/'new.pem'
        for key in (cls.key,cls.new):
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True,timeout=10)
            key.chmod(0o600)
        cls.pub=w.public_of(cls.key);cls.npub=w.public_of(cls.new)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        p=pathlib.Path(tempfile.mkdtemp(dir=self.base));self.ad=p/'admin';self.cl=p/'client';self.ad.mkdir(mode=0o700);self.cl.mkdir(mode=0o700)
        self.gen,_=w.enroll(self.ad,'synthetic',self.key);w.enroll_client(self.cl,self.gen,self.pub)
    def peer(self,req):return w.authority(self.ad,self.key,req)
    def test_local_rollback_and_unavailable_never_dispatch(self):
        first=self.cl/'checkpoint.json';original=first.read_bytes()
        seen=[]
        def dispatch(h):seen.append(h);return 'ACK'
        self.assertEqual(w.guarded_dispatch(self.cl,self.pub,self.peer,'a'*64,dispatch),'ACK')
        latest=first.read_bytes();self.assertNotEqual(original,latest)
        w.atomic(first,original);# local checkpoint rollback + client nonce history absent
        with self.assertRaises(ValueError):w.guarded_dispatch(self.cl,self.pub,self.peer,'b'*64,dispatch)
        w.atomic(first,latest)
        def dead(req):raise TimeoutError('fixture unavailable')
        with self.assertRaises(TimeoutError):w.guarded_dispatch(self.cl,self.pub,dead,'b'*64,dispatch)
        self.assertEqual(len(seen),1)
    def test_conflicting_and_replayed_signed_status(self):
        a=w.message('status',self.gen,secrets.token_hex(32));ret=self.peer(a)
        with self.assertRaises(ValueError):w.authority(self.ad,self.key,a)
        with self.assertRaises(ValueError):w.transact(self.cl,self.pub,lambda _:ret)
        with self.assertRaises(ValueError):w.transact(self.cl,self.npub,self.peer)
    def test_rotation_and_old_key_rejection(self):
        def peer(q):return w.authority(self.ad,self.key,q,self.new if q['kind']=='rotate' else None)
        h=w.transact(self.cl,self.pub,peer,next_pub=self.npub)
        self.assertEqual((h['epoch'],h['pin']),(2,w.digest(self.npub)))
        with self.assertRaises(ValueError):w.transact(self.cl,self.pub,self.peer)
        with self.assertRaises(ValueError):w.transact(self.cl,self.npub,self.peer)
        new_peer=lambda q:w.authority(self.ad,self.new,q)
        self.assertEqual(w.transact(self.cl,self.npub,new_peer),h)
        with self.assertRaises(FileExistsError):w.enroll(self.ad,'synthetic',self.new)
        self.assertEqual(w.transact(self.cl,self.npub,new_peer,event='a'*64)['seq'],2)
    def test_rotation_conflict_and_intent_hold(self):
        def corrupt(q):
            r=w.authority(self.ad,self.key,q,self.new if q['kind']=='rotate' else None)
            if q['kind']=='rotate':r['next_signature']=r['signature']
            return r
        with self.assertRaises(ValueError):w.transact(self.cl,self.pub,corrupt,next_pub=self.npub)
        self.assertTrue((self.cl/'intent.json').exists())
        with self.assertRaises(ValueError):w.transact(self.cl,self.pub,self.peer)
        self.assertNotEqual(json.loads((self.cl/'checkpoint.json').read_bytes())['pin'],w.digest(self.npub))
    def test_replay_and_concurrent_authority(self):
        h=self.gen
        for i in range(101):
            req=w.message('advance',h,secrets.token_hex(32),hashlib.sha256(str(i).encode()).hexdigest())
            ret=self.peer(req);h=w.verify_receipt(req,ret,self.pub)
            with self.assertRaises(ValueError):self.peer(req)
        reqs=[w.message('advance',h,secrets.token_hex(32),secrets.token_hex(32)) for _ in range(8)]
        def attempt(q):
            try:return self.peer(q)
            except ValueError:return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:res=list(ex.map(attempt,reqs))
        self.assertEqual(sum(x is not None for x in res),1)
        print('WITNESS2 transitions=101 replay_denials=101 concurrent_single_winner=1')
    def test_missing_authority_and_ambiguous_commit(self):
        def uncertain(q):
            r=self.peer(q)
            if q['kind']=='advance':raise TimeoutError('lost response')
            return r
        with self.assertRaises(TimeoutError):w.transact(self.cl,self.pub,uncertain,event='a'*64)
        self.assertTrue((self.cl/'intent.json').exists())
        with self.assertRaises(ValueError):w.transact(self.cl,self.pub,self.peer)
        (self.ad/'authority.db').unlink()
        req=w.message('status',self.gen,secrets.token_hex(32))
        with self.assertRaises(FileNotFoundError):self.peer(req)
        self.assertFalse((self.ad/'authority.db').exists())
    def test_joint_trust_domain_rollback_negative(self):
        # If BOTH authority and local checkpoint roll back, independent pin
        # alone cannot detect it. Explicit negative control, not a pass claim.
        olddb=(self.ad/'authority.db').read_bytes()
        oldlocal=(self.cl/'checkpoint.json').read_bytes()
        w.transact(self.cl,self.pub,self.peer,event='a'*64)
        (self.ad/'authority.db').write_bytes(olddb)
        w.atomic(self.cl/'checkpoint.json',oldlocal)
        self.assertEqual(w.transact(self.cl,self.pub,self.peer),self.gen)
        print('WITNESS2 joint_domain_compromise=UNDETECTABLE negative_control_retained')
    def test_native_gate_no_dispatch_on_conflict(self):
        payload=b'fixture';expected=w.digest(payload)
        class NativeFixture:
            sent=0
            def state(self,_):return dict(active=True,repo='fixture/repo',issue=1)
            def reviewed_file(self,p,e):return payload
            def native_send(self,*args):self.sent+=1;return 'ACKED',1
        nfix=NativeFixture()
        self.assertEqual(n.witnessed_send(self.cl,self.cl/'payload',expected,None,self.cl,self.pub,self.peer,nfix),('ACKED',1))
        oldh=self.gen;w.atomic(self.cl/'checkpoint.json',w.wire(oldh))
        with self.assertRaises(ValueError):n.witnessed_send(self.cl,self.cl/'payload',expected,None,self.cl,self.pub,self.peer,nfix)
        self.assertEqual(nfix.sent,1)
    def test_original_v1_connection_closed(self):
        # New instrumentation, not replay of historical cohort.
        db=self.ad/'v1.db';calls=[]
        real=sqlite3.connect
        class Conn(sqlite3.Connection):
            def close(self):calls.append(1);super().close()
        old.sqlite3.connect=lambda *a,**k:real(*a,**k,factory=Conn)
        try:
            req=old.request('fixture',old.GENESIS,1,'a'*64,'b'*64)
            old.advance(db,self.key,req)
            with self.assertRaises(ValueError):old.advance(db,self.key,req)
        finally:old.sqlite3.connect=real
        self.assertEqual(len(calls),2)
if __name__=='__main__':
    print('G07 synthetic fixture; independent_admin=false',flush=True)
    unittest.main(verbosity=2)
