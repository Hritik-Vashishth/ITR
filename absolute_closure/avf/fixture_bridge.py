"""Bounded AVF fixture bridge. No arbitrary argv or shell admission."""
import argparse, getpass, hashlib, hmac, io, json, os, queue, secrets, sys, threading, time, urllib.request, urllib.error
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler

PIN="ff6e0c30f4e83faaf6b81cfa2f891df296de0b056e0a2c77416d6b09109bb293"
ROOT=Path("/root/itr-bridge")
CG=Path("/sys/fs/cgroup/itr-qualification")
URL="http://192.168.64.3:8765"
FIX={"normal":'print("AVF_FIXTURE")',"sleep":"import time;time.sleep(2.5)","flood":'print("x"*8192)',"memory":"import time;x=bytearray(96*1024*1024);time.sleep(.2)"}
def mac(key,raw): return hmac.new(key,raw,hashlib.sha256).hexdigest()
def encode(x): return json.dumps(x,sort_keys=True,separators=(",",":")).encode()
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def guest():
    pkg=ROOT/"candidate.pyz"
    if digest(pkg)!=PIN: raise RuntimeError("backend pin")
    sys.path.insert(0,str(pkg))
    import itr_terminal as term
    key=secrets.token_bytes(32); seen=set(); jobs={}; q=queue.Queue(1); lock=threading.Lock()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_POST(self):
            self.connection.settimeout(3)
            try:
                if self.path!="/bridge": raise ValueError()
                n=int(self.headers.get("Content-Length","0"))
                if not 0<n<=2048: raise ValueError()
                raw=self.rfile.read(n)
                if len(raw)!=n or not hmac.compare_digest(self.headers.get("X-ITR-Signature",""),mac(key,raw)): raise ValueError()
                r=json.loads(raw); nonce=r["nonce"]
                if not isinstance(nonce,str) or len(nonce)!=32 or abs(time.time()-r["time"])>30: raise ValueError()
                with lock:
                    if nonce in seen or len(seen)>=4096: raise ValueError()
                    seen.add(nonce)
                    op=r["op"]
                    if op=="attest": out={"backend":digest(pkg)}
                    elif op=="start":
                        fixture=r["fixture"]
                        if fixture not in FIX or len(jobs)>=32 or any(j["state"]!="done" for j in jobs.values()): raise ValueError()
                        jid=secrets.token_hex(16)
                        jobs[jid]={"fixture":fixture,"state":"queued","lease":time.monotonic()+1.5,"stop":None,"started":False}
                        q.put_nowait(jid);out={"job":jid}
                    elif op in ("status","renew","revoke","cancel"):
                        j=jobs[r["job"]]
                        if op=="renew" and j["state"]!="done" and j["stop"] is None and time.monotonic()<j["lease"]: j["lease"]=time.monotonic()+1.5
                        if op in ("revoke","cancel") and j["state"]!="done": j["stop"]=j["stop"] or op
                        out={k:v for k,v in j.items() if k!="lease"}
                    else: raise ValueError()
                raw=encode({"nonce":nonce,"result":out})
                self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.send_header("X-ITR-Signature",mac(key,raw));self.end_headers();self.wfile.write(raw)
            except Exception:
                self.send_error(403)
    server=HTTPServer(("192.168.64.3",8765),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    print("SESSION_KEY="+key.hex(),flush=True)
    try:
        while True:
            jid=q.get();j=jobs[jid];out=io.BytesIO()
            def authorized():
                with lock: return j["stop"] is None and time.monotonic()<j["lease"]
            def started(pid):
                with lock: j["started"]=True
            with lock: j["state"]="running"
            result={}
            try:
                if digest(pkg)!=PIN: raise RuntimeError("backend changed")
                rc=term.capture_bytes([sys.executable,"-I","-B","-c",FIX[j["fixture"]]],out,lambda _:None,limit=128 if j["fixture"]=="flood" else 4096,timeout=4,authorized=authorized,started=started,cgroup_root=CG,hard_memory_limit=64*1024*1024,pids_limit=16)
                result={"rc":rc,"reason":"EXIT","cleanup_failure":None}
            except term.CaptureHeld as e:
                result={"reason":e.reason,"cleanup_failure":getattr(e,"cleanup_failure",None)}
            except Exception as e:
                result={"reason":"UNEXPECTED_"+type(e).__name__,"cleanup_failure":"unconfirmed"}
            with lock:
                j.update(result,output=out.getvalue().decode("utf-8","replace"),state="done")
    finally: server.shutdown();server.server_close()

def host():
    key=bytes.fromhex(getpass.getpass("Alpine SESSION_KEY: "))
    assert len(key)==32
    def request(op,**kw):
        raw=encode(dict(op=op,nonce=secrets.token_hex(16),time=time.time(),**kw))
        return exchange(raw)
    def exchange(raw,signature=None):
        req=urllib.request.Request(URL+"/bridge",data=raw,headers={"X-ITR-Signature":signature or mac(key,raw)})
        with urllib.request.urlopen(req,timeout=4) as r:
            out=r.read(16385);assert len(out)<=16384
            assert hmac.compare_digest(r.headers["X-ITR-Signature"],mac(key,out))
        d=json.loads(out);assert d["nonce"]==json.loads(raw)["nonce"];return d["result"]
    def denied(raw,sig=None):
        try: exchange(raw,sig)
        except urllib.error.HTTPError as e: assert e.code==403
        else: raise AssertionError("unexpected admission")
    raw=encode(dict(op="attest",nonce=secrets.token_hex(16),time=time.time()))
    denied(raw,"0"*64);assert exchange(raw)["backend"]==PIN;denied(raw)
    denied(encode(dict(op="start",fixture="arbitrary",nonce=secrets.token_hex(16),time=time.time())))
    evidence={"backend":PIN,"bad_hmac_denied":True,"replay_denied":True,"unknown_fixture_denied":True,"fixtures":[]}
    for fixture,action,expected in [("normal",None,"EXIT"),("flood",None,"CAPTURE_TOO_LARGE"),("memory",None,"CGROUP_MEMORY_LIMIT"),("sleep","revoke","CAPTURE_AUTHORIZATION_REVOKED"),("sleep","cancel","CAPTURE_AUTHORIZATION_REVOKED"),("sleep","expire","CAPTURE_AUTHORIZATION_REVOKED")]:
        jid=request("start",fixture=fixture)["job"];deadline=time.monotonic()+8;acted=False
        while time.monotonic()<deadline:
            j=request("status",job=jid)
            if j["state"]=="done": break
            if action in ("revoke","cancel") and j["started"] and not acted:
                request(action,job=jid);acted=True
            if action is None or (action in ("revoke","cancel") and not acted): request("renew",job=jid)
            time.sleep(.05)
        else: raise RuntimeError("fixture deadline")
        assert j["reason"]==expected and j["cleanup_failure"] is None and j["started"],j
        if action in ("revoke","cancel"): assert acted and j["stop"]==action
        if fixture=="normal": assert j["rc"]==0 and j["output"]=="AVF_FIXTURE\n"
        evidence["fixtures"].append(dict(action=action,**j))
    print(json.dumps(evidence,indent=2))
    print("AVF_FIXED_FIXTURE_BRIDGE_PASS; VM lifecycle and independent descendant inventory remain held")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("role",choices=["guest","host"]);a=p.parse_args()
    (guest if a.role=="guest" else host)()
