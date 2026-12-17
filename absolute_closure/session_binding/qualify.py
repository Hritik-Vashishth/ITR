"""Deterministic concurrent registry tests; optional real private GitHub run."""
import concurrent.futures as cf
import hashlib, json, pathlib, sys, tempfile, threading, time, unittest, uuid
from binding import *

class Memory:
    def __init__(self):
        self.lock=threading.Lock(); self.files={}; self.issues={}; self.barrier=None
    def read(self,k):
        with self.lock:
            b=self.files.get(k)
            return (decode(b),blob(b)) if b else (None,None)
    def write(self,k,r,sha):
        if self.barrier: self.barrier.wait(timeout=5)
        with self.lock:
            b=self.files.get(k)
            if (blob(b) if b else None)!=sha: raise Conflict("CAS")
            self.files[k]=encode(r)
    def allocate(self,sid):
        with self.lock:
            n=len(self.issues)+2; self.issues[n]=sid; return n
    def check_issue(self,r): need(self.issues.get(r["issue"])==r["session"],"wrong issue")

def keys(): return [identity(["https://chatgpt.com/c/"+str(uuid.uuid4())]) for _ in range(3)]
def all3(fn,items):
    with cf.ThreadPoolExecutor(3) as pool: return list(pool.map(fn,items))
def attempt(fn):
    try: return fn()
    except Held: return None

class Tests(unittest.TestCase):
    def setUp(self):
        self.now=12345; self.s=Memory(); self.r=Registry(self.s,lambda:self.now); self.k=keys()
    def test_three_parallel_isolation(self):
        a=all3(self.r.register,self.k)
        self.assertEqual(len({x["issue"] for x in a}),3)
        self.assertEqual(len({x["session"] for x in a}),3)
        for x in a:
            with self.assertRaises(Held): self.r.authorize(x["conversation"],x["session"])
        paired=all3(lambda x:self.r.pair(x["conversation"],x["session"]),list(reversed(a)))
        for x in paired:
            self.assertEqual(self.r.authorize(x["conversation"],x["session"]),x)
            for y in paired:
                if x!=y:
                    with self.assertRaises(Held): self.r.authorize(x["conversation"],y["session"])
        self.r.revoke(a[0]["conversation"],a[0]["session"])
        with self.assertRaises(Held): self.r.discover(a[0]["conversation"])
        self.r.authorize(a[1]["conversation"],a[1]["session"])
        self.now+=TTL
        for x in a:
            with self.assertRaises(Held): self.r.authorize(x["conversation"],x["session"])
    def test_atomic_register_collision(self):
        self.s.barrier=threading.Barrier(3)
        a=all3(lambda _:attempt(lambda:self.r.register(self.k[0])),range(3))
        self.assertEqual(sum(x is not None for x in a),1)
        self.assertEqual(len(self.s.files),1)
    def test_atomic_pair_collision(self):
        a=self.r.register(self.k[0]); self.s.barrier=threading.Barrier(3)
        r=all3(lambda _:attempt(lambda:self.r.pair(self.k[0],a["session"])),range(3))
        self.assertEqual(sum(x is not None for x in r),1)
    def test_atomic_pair_revocation_race(self):
        a=self.r.register(self.k[0]); self.s.barrier=threading.Barrier(2)
        with cf.ThreadPoolExecutor(2) as p:
            f=p.submit(attempt,lambda:self.r.pair(self.k[0],a["session"]))
            g=p.submit(attempt,lambda:self.r.revoke(self.k[0],a["session"]))
            self.assertEqual(sum(x is not None for x in (f.result(),g.result())),1)
        # Retry explicit revocation after CAS loss, never silently pair.
        self.s.barrier=None
        self.r.revoke(self.k[0],a["session"])
        with self.assertRaises(Held): self.r.authorize(self.k[0],a["session"])
    def test_expiry_replacement_and_rollback(self):
        a=self.r.register(self.k[0]); self.now-=1
        with self.assertRaises(Held): self.r.discover(self.k[0])
        self.now+=TTL+1
        b=self.r.register(self.k[0])
        self.assertNotEqual(a["issue"],b["issue"])
        with self.assertRaises(Held): self.r.pair(self.k[0],a["session"])
    def test_ambiguity_and_url(self):
        for x in ([],["https://chatgpt.com/c/"+str(uuid.uuid4())]*2,["https://chatgpt.com/"],["https://chatgpt.com.evil/c/"+str(uuid.uuid4())]):
            with self.assertRaises(Held): identity(x)
    def test_wrong_route(self):
        a=self.r.register(self.k[0]); self.s.issues[a["issue"]]="wrong"
        with self.assertRaises(Held): self.r.pair(self.k[0],a["session"])

def live(pkg):
    pkg=pathlib.Path(pkg).resolve()
    need(hashlib.sha256(pkg.read_bytes()).hexdigest()=="ff6e0c30f4e83faaf6b81cfa2f891df296de0b056e0a2c77416d6b09109bb293","retained candidate pin")
    s=GitHub(); r=Registry(s); k=keys(); registered=[]
    try:
        # Distinct synthetic chats, real authenticated private routes; no user data.
        with cf.ThreadPoolExecutor(3) as pool:
            fs=[pool.submit(r.register,key) for key in k]
            for f in fs:
                try: registered.append(f.result())
                except Held as e: print("LIVE registration HELD",str(e))
        need(len(registered)==3,"three registrations")
        paired=all3(lambda x:r.pair(x["conversation"],x["session"]),registered)
        need(len({x["issue"] for x in paired})==3,"routes distinct")
        for x in paired:
            r.authorize(x["conversation"],x["session"])
            for y in paired:
                if x!=y: need(attempt(lambda:r.authorize(x["conversation"],y["session"])) is None,"cross-route allowed")
        # Real preserved native runtime, synthetic reviewed payload only.
        env=dict(os.environ,GH_TOKEN=s.token)
        output=[]
        with tempfile.TemporaryDirectory(prefix="itr-binding-live-") as td:
            root=pathlib.Path(td)
            payload=root/"payload.txt"; payload.write_text("ITR binding qualification synthetic "+str(uuid.uuid4())+"\n")
            digest=hashlib.sha256(payload.read_bytes()).hexdigest()
            def cmd(*args,check=True):
                return subprocess.run([sys.executable,"-I","-B",str(pkg),*map(str,args)],env=env,capture_output=True,text=True,timeout=120,check=check)
            def relay(x):
                current=r.authorize(x["conversation"],x["session"])
                remaining=current["expires"]-int(time.time())
                need(remaining>0,"expired before send")
                parent=root/str(x["issue"]); parent.mkdir(mode=0o700)
                scope=cmd("lease-open",parent,REPO,x["issue"],os.getpid(),"--ttl",remaining).stdout.strip()
                try:
                    result=cmd("native-send",scope,payload,digest,"--reviewed").stdout.strip().split()
                    need(len(result)==2 and result[0]=="ACKED" and result[1].isdigit(),"native ACK")
                    cid=int(result[1]); read=cmd("native-read",REPO,x["issue"],cid,digest).stdout
                    need(read.startswith("NATIVE_WAN_VERIFIED "+str(cid)+" "),"native readback")
                    for y in paired:
                        if y!=x:
                            need(cmd("native-read",REPO,y["issue"],cid,digest,check=False).returncode!=0,"cross-issue read accepted")
                    return (x["issue"],cid)
                finally: cmd("lease-close",scope)
            output=all3(relay,paired)
        for issue,cid in output: print("AUTO-ITR VERIFIED",cid,"issue",issue,"sha256",digest)
        print(json.dumps({"live":"PASS","issues":[x["issue"] for x in paired],"exact_browser_pairing":False},sort_keys=True))
    finally:
        failures=0
        for x in registered:
            try:
                r.revoke(x["conversation"],x["session"])
                print("REVOKED",x["issue"])
            except Held: failures+=1; print("REVOCATION_HELD",x["issue"])
        need(failures==0,"remote revocation held")
if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--live": live(sys.argv[2])
    else: unittest.main()
