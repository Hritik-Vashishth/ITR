"""Synthetic provider proof controls. Never configure a fixture as live provider."""
import concurrent.futures, hashlib, pathlib, subprocess,tempfile,threading,unittest
from origin_gate import Gate,Held,canonical

class Registry:
    def __init__(self):
        self.lock=threading.Lock()
        self.rows={str(i)*64:dict(session=str(i+3)*64,issue=i+10,state="pending") for i in (1,2,3)}
        self.writes=0
    def discover(self,key):
        with self.lock: return dict(self.rows[key])
    def pair(self,key,session):
        with self.lock:
            r=self.rows[key]
            if r["session"]!=session or r["state"]!="pending": raise Held("CAS")
            r["state"]="paired"; self.writes+=1
            return dict(r)

class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix="itr-fixture-signer-")
        cls.root=pathlib.Path(cls.temp.name)
        cls.private=cls.root/"fixture.key"
        cls.public=cls.root/"fixture.pub"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(cls.private)],check=True,capture_output=True,timeout=30)
        subprocess.run(["openssl","pkey","-in",str(cls.private),"-pubout","-out",str(cls.public)],check=True,capture_output=True,timeout=10)
    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()
    def setUp(self):
        self.now=1000; self.reg=Registry()
        k=self.public.read_bytes()
        self.g=Gate("SYNTHETIC_FIXTURE_ONLY",k,hashlib.sha256(k).hexdigest(),clock=lambda:self.now)
    def sign(self,p):
        return subprocess.run(["openssl","dgst","-sha256","-sign",str(self.private)],input=canonical(p),capture_output=True,check=True,timeout=10).stdout
    def challenge(self,i=1):
        return self.g.challenge(str(i)*64,str(i+3)*64,i+10)
    def test_three_concurrent(self):
        qs=[self.challenge(i) for i in (1,2,3)]
        def f(q): return self.g.pair(self.reg,q,self.sign(q))
        with concurrent.futures.ThreadPoolExecutor(3) as p: a=list(p.map(f,reversed(qs)))
        self.assertEqual({q["issue"] for q in a},{11,12,13})
        self.assertEqual(self.reg.writes,3)
    def test_wrong_origin(self):
        q=self.challenge(); q["conversation"]="2"*64
        with self.assertRaises(Held): self.g.pair(self.reg,q,self.sign(q))
        self.assertEqual(self.reg.writes,0)
    def test_wrong_issue(self):
        q=self.challenge(); q["issue"]=12
        with self.assertRaises(Held): self.g.pair(self.reg,q,self.sign(q))
        self.assertEqual(self.reg.writes,0)
    def test_wrong_session(self):
        q=self.challenge(); q["session"]="5"*64
        with self.assertRaises(Held): self.g.pair(self.reg,q,self.sign(q))
        self.assertEqual(self.reg.writes,0)
    def test_forgery(self):
        q=self.challenge()
        with self.assertRaises(Held): self.g.pair(self.reg,q,b"not a signature")
        self.assertEqual(self.reg.writes,0)
    def test_replay(self):
        q=self.challenge(); sig=self.sign(q)
        self.g.pair(self.reg,q,sig)
        with self.assertRaises(Held): self.g.pair(self.reg,q,sig)
        self.assertEqual(self.reg.writes,1)
    def test_expiry(self):
        q=self.challenge(); self.now+=30
        with self.assertRaises(Held): self.g.pair(self.reg,q,self.sign(q))
        self.assertEqual(self.reg.writes,0)
    def test_rollback(self):
        q=self.challenge(); self.now-=1
        with self.assertRaises(Held): self.g.pair(self.reg,q,self.sign(q))
        self.assertEqual(self.reg.writes,0)
    def test_unconfigured_and_unpinned(self):
        for g in [Gate(),Gate("fixture",self.public.read_bytes(),"0"*64)]:
            with self.assertRaises(Held): g.challenge("1"*64,"4"*64,11)
        self.assertEqual(self.reg.writes,0)
    def test_registry_replaced(self):
        q=self.challenge();self.reg.rows[q["conversation"]]["session"]="f"*64
        with self.assertRaises(Held): self.g.pair(self.reg,q,self.sign(q))
        self.assertEqual(self.reg.writes,0)
    def test_duplicate_concurrent(self):
        q=self.challenge();sig=self.sign(q)
        def f(_):
            try: self.g.pair(self.reg,q,sig); return True
            except Held: return False
        with concurrent.futures.ThreadPoolExecutor(3) as p: a=list(p.map(f,range(3)))
        self.assertEqual(sum(a),1)
        self.assertEqual(self.reg.writes,1)

if __name__=="__main__": unittest.main()
