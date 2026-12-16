"""Bounded AVF fixture bridge. No arbitrary argv or shell admission."""
import argparse, subprocess, getpass, hashlib, hmac, io, json, os, queue, secrets, sys, threading, time, urllib.request, urllib.error
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler

PIN="ff6e0c30f4e83faaf6b81cfa2f891df296de0b056e0a2c77416d6b09109bb293"
ROOT=Path("/root/itr-bridge")
CG=Path("/sys/fs/cgroup/itr-qualification")
URL="http://192.168.64.3:8765"
# Fixed, finite, escaped process-tree fixtures; no supplied source or argv.
CHILD = '''import os,sys,subprocess,time
def identity():
    p=os.getpid()
    return str(p)+" "+open("/proc/"+str(p)+"/stat").read().rsplit(")",1)[1].split()[19]
if sys.argv[1]=="child":
    g=subprocess.Popen([sys.executable,"-I","-B","-c",sys.argv[2],"grandchild"],start_new_session=True,stdout=subprocess.PIPE)
    print(identity(),flush=True)
    print(g.stdout.readline().decode().strip(),flush=True)
else:
    print(identity(),flush=True)
time.sleep(12)
'''
PARENT = '''import sys,subprocess,time
c=subprocess.Popen([sys.executable,"-I","-B","-c",sys.argv[1],"child",sys.argv[1]],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
for _ in range(2):
    row=c.stdout.readline().decode().strip()
    assert len(row.split())==2
    print(row,flush=True)
if sys.argv[2]!="tree_exit":time.sleep(8)
'''
FIX={n:PARENT for n in ("tree_exit","tree_cancel","tree_expire","tree_revoke")}
def inventory(raw):
    rows=[]
    for line in raw.decode("ascii").splitlines():
        pid,start=line.split()
        if not pid.isdecimal() or not start.isdecimal():raise ValueError("identity")
        try:
            tail=Path("/proc",pid,"stat").read_text().rsplit(")",1)[1].split()
            active=tail[19]==start and tail[0]!="Z"
        except FileNotFoundError:active=False
        rows.append({"pid":int(pid),"start":int(start),"active":active})
    if len(rows)!=2 or len({r["pid"] for r in rows})!=2:raise ValueError("incomplete tree evidence")
    return rows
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
                    elif op=="shutdown":
                        if len(jobs)!=4 or any(j["state"]!="done" for j in jobs.values()): raise ValueError()
                        if any(j.get("cleanup_failure") is not None or not j.get("before") or not j.get("after") or any(x["active"] for x in j["after"]) for j in jobs.values()):raise ValueError()
                        q.put_nowait(None);out={"shutdown":"accepted"}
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
            jid=q.get()
            if jid is None:break
            j=jobs[jid];out=io.BytesIO()
            def emit(_):
                if len(out.getvalue().splitlines())==2:
                    rows=inventory(out.getvalue())
                    with lock:
                        if "before" not in j:j["before"]=rows
            def authorized():
                with lock: return j["stop"] is None and time.monotonic()<j["lease"]
            def started(pid):
                with lock: j["started"]=True
            with lock: j["state"]="running"
            result={}
            try:
                if digest(pkg)!=PIN: raise RuntimeError("backend changed")
                rc=term.capture_bytes([sys.executable,"-I","-B","-c",FIX[j["fixture"]],CHILD,j["fixture"]],out,emit,limit=4096,timeout=5,authorized=authorized,started=started,cgroup_root=CG,hard_memory_limit=64*1024*1024,pids_limit=16)
                result={"rc":rc,"reason":"EXIT","cleanup_failure":None}
            except term.CaptureHeld as e:
                result={"reason":e.reason,"cleanup_failure":getattr(e,"cleanup_failure",None)}
            except Exception as e:
                result={"reason":"UNEXPECTED_"+type(e).__name__,"cleanup_failure":"unconfirmed"}
            try:
                result["after"]=inventory(out.getvalue())
            except Exception:
                result["cleanup_failure"]="independent inventory incomplete"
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
    # Existing AVF instance: snapshot exact process identity, never signal it.
    launcher=str(Path.home()/"itr-alpine-avf"/"alpine-vm")
    rows=subprocess.check_output(["/bin/ps","-axo","pid=,command="],text=True).splitlines()
    matches=[int(x.strip().split(None,1)[0]) for x in rows if len(x.strip().split(None,1))==2 and x.strip().split(None,1)[1].startswith(launcher+" ")]
    if len(matches)!=1:raise RuntimeError("expected one existing AVF launcher")
    pid=matches[0]
    def identity():
        p=subprocess.run(["/bin/ps","-p",str(pid),"-o","lstart=","-o","command="],capture_output=True,text=True)
        return p.stdout.strip() if p.returncode==0 else None
    original=identity()
    assert original and launcher in original
    assert request("attest")["backend"]==PIN
    evidence={"backend":PIN,"vm_pid":pid,"fixtures":[]}
    for fixture,action,expected in [("tree_exit",None,"EXIT"),("tree_cancel","cancel","CAPTURE_AUTHORIZATION_REVOKED"),("tree_expire","expire","CAPTURE_AUTHORIZATION_REVOKED"),("tree_revoke","revoke","CAPTURE_AUTHORIZATION_REVOKED")]:
        jid=request("start",fixture=fixture)["job"];deadline=time.monotonic()+9;acted=False
        while time.monotonic()<deadline:
            j=request("status",job=jid)
            if j["state"]=="done":break
            ready=bool(j.get("before")) and all(x["active"] for x in j["before"])
            if ready and action in ("revoke","cancel") and not acted:
                request(action,job=jid);acted=True
            if action is None or not ready:request("renew",job=jid)
            time.sleep(.05)
        else:raise RuntimeError("fixture deadline")
        assert j["reason"]==expected and j["cleanup_failure"] is None and j["started"],j
        assert len(j["before"])==len(j["after"])==2 and all(x["active"] for x in j["before"]) and not any(x["active"] for x in j["after"]),j
        assert [(x["pid"],x["start"]) for x in j["before"]]==[(x["pid"],x["start"]) for x in j["after"]],j
        if action in ("revoke","cancel"):assert acted and j["stop"]==action
        if action is None:assert j["rc"]==0
        evidence["fixtures"].append(dict(action=action,**j))
    print(json.dumps(evidence,indent=2),flush=True)
    assert identity()==original
    assert request("shutdown")["shutdown"]=="accepted"
    start=time.monotonic()
    while time.monotonic()-start<30:
        if identity()!=original:
            print(json.dumps({"vm_exit_observed":True,"seconds":time.monotonic()-start,"pid":pid}),flush=True)
            print("AVF_TREE_AND_EXISTING_VM_SHUTDOWN_PASS",flush=True)
            return
        time.sleep(.25)
    raise RuntimeError("VM shutdown not observed within 30 seconds")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("role",choices=["guest","host"]);a=p.parse_args()
    (guest if a.role=="guest" else host)()
