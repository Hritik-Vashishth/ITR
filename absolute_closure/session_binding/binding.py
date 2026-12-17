"""ITR Automatic Session Binding I. Metadata only; no command execution from chat."""
import argparse, base64, hashlib, json, os, pathlib, re, secrets, subprocess, sys, time
import urllib.request, urllib.error
from urllib.parse import urlsplit

REPO = "Hritik-Vashishth/ITR-BRIDGE"
REPO_ID = 1499559998
BRANCH = "itr-session-binding-v1"
TTL = 900
HEX = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
class Held(Exception): pass
class Conflict(Held): pass

def need(x, msg):
    if not x: raise Held(msg)

def canonical(url):
    p = urlsplit(url)
    need(p.scheme == "https" and p.netloc == "chatgpt.com" and not p.query and not p.fragment, "exact saved ChatGPT conversation URL required")
    m = re.fullmatch(r"/(?:g/g-[A-Za-z0-9_-]+/)?c/(" + UUID.pattern + r")/?", p.path)
    need(m, "saved conversation required")
    return hashlib.sha256(("itr-binding-v1:" + m[1]).encode()).hexdigest()

def identity(urls):
    # Never infer identity from recency, ordering, count of registrations or title.
    need(len(urls) == 1, "AMBIGUOUS_OR_MISSING_CONVERSATION")
    return canonical(urls[0])

def chrome_identity():
    need(sys.platform == "darwin", "Mac Chrome selection unavailable")
    # Explicit owner gesture: select intended saved chat in the front Chrome
    # window before itr on. No browsing history, content, cookies or JS access.
    script = 'tell application "Google Chrome" to get URL of active tab of front window'
    running = subprocess.run(["/usr/bin/pgrep", "-x", "Google Chrome"], capture_output=True, timeout=5)
    need(running.returncode == 0, "Chrome not running")
    p = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=20)
    need(p.returncode == 0, "Chrome selection unavailable or Automation permission denied")
    return identity(p.stdout.strip().splitlines())

def encode(x): return (json.dumps(x, sort_keys=True, separators=(",", ":"))+"\n").encode()
def blob(b): return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def unique(pairs):
    d = {}
    for k,v in pairs:
        need(k not in d, "duplicate JSON field")
        d[k]=v
    return d

def decode(b): return json.loads(b, object_pairs_hook=unique)

def validate(r, key):
    need(type(r) is dict and set(r)=={"version","conversation","session","issue","created","expires","state","revision"}, "registry schema")
    need(r["version"]==1 and r["conversation"]==key and HEX.fullmatch(key) and HEX.fullmatch(r["session"]), "registry identity")
    need(type(r["issue"]) is int and r["issue"]>1 and type(r["created"]) is int and type(r["expires"]) is int and r["expires"]==r["created"]+TTL, "registry route or deadline")
    need(r["state"] in ("pending","paired","revoked") and type(r["revision"]) is int and r["revision"]>=1, "registry state")
    return r

def active(r, now):
    return r["state"]!="revoked" and r["created"] <= now < r["expires"]

class Registry:
    def __init__(self, store, clock=time.time): self.store,self.clock=store,clock
    def get(self,key):
        need(isinstance(key,str) and HEX.fullmatch(key), "invalid identity")
        r,sha=self.store.read(key)
        if r is not None: validate(r,key)
        return r,sha
    def register(self,key):
        old,sha=self.get(key); now=int(self.clock())
        need(old is None or not active(old,now), "conversation already reserved")
        sid=secrets.token_hex(32)
        issue=self.store.allocate(sid)
        now=int(self.clock())
        r=dict(version=1,conversation=key,session=sid,issue=issue,created=now,expires=now+TTL,state="pending",revision=1 if old is None else old["revision"]+1)
        validate(r,key)
        # Conflicted allocation is intentionally retained, never reused.
        self.store.write(key,r,sha)
        return r
    def discover(self,key):
        r,_=self.get(key)
        need(r is not None and active(r,int(self.clock())), "no current registration")
        self.store.check_issue(r)
        return r
    def pair(self,key,session):
        r,sha=self.get(key)
        need(r is not None and active(r,int(self.clock())) and r["session"]==session and r["state"]=="pending", "no matching pending registration")
        self.store.check_issue(r)
        r=dict(r,state="paired",revision=r["revision"]+1)
        self.store.write(key,r,sha)
        return r
    def authorize(self,key,session):
        r=self.discover(key)
        need(r["session"]==session and r["state"]=="paired", "not paired")
        return r
    def revoke(self,key,session):
        r,sha=self.get(key)
        need(r is not None and r["session"]==session, "not current session")
        if r["state"]=="revoked": return r
        r=dict(r,state="revoked",revision=r["revision"]+1)
        self.store.write(key,r,sha)
        return r

class GitHub:
    def __init__(self):
        self.token=subprocess.check_output(["gh","auth","token","--hostname","github.com"],text=True,timeout=15).strip()
        need(self.token and not re.search(r"\s",self.token), "no GitHub credential")
        q=self.request("GET","")
        need(q.get("id")==REPO_ID and q.get("private") is True and q.get("visibility")=="private" and q.get("full_name","").lower()==REPO.lower(),"bridge identity")
        self.request("GET","/git/ref/heads/"+BRANCH)
    def request(self,method,path,body=None,allow_missing=False):
        req=urllib.request.Request("https://api.github.com/repos/"+REPO+path, data=None if body is None else encode(body),method=method,headers={"Authorization":"Bearer "+self.token,"User-Agent":"ITR-binding-v1","Accept":"application/vnd.github+json","Content-Type":"application/json"})
        # Do not follow redirects with credentials.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**k): return None
        try:
            with urllib.request.build_opener(NoRedirect()).open(req,timeout=15) as f:
                need(f.status in (200,201), "HTTP held")
                b=f.read(1024*1024+1); need(len(b)<=1024*1024,"oversize response")
                return decode(b)
        except urllib.error.HTTPError as e:
            if e.code==404 and allow_missing: return None
            if e.code in (409,422) and method=="PUT": raise Conflict("registry CAS rejected") from None
            raise Held("GitHub HTTP "+str(e.code)) from None
        except (OSError,ValueError) as e: raise Held("GitHub unavailable; no blind retry") from None
    def path(self,key): return "/contents/binding/v1/"+key+".json"
    def read(self,key):
        x=self.request("GET",self.path(key)+"?ref="+BRANCH,allow_missing=True)
        if x is None: return None,None
        need(x.get("encoding")=="base64" and x.get("path")=="binding/v1/"+key+".json","registry path")
        raw=base64.b64decode("".join(x["content"].split()),validate=True)
        need(blob(raw)==x["sha"], "registry blob mismatch")
        return decode(raw),x["sha"]
    def write(self,key,r,sha):
        body=dict(message="ITR binding metadata "+r["state"],branch=BRANCH,content=base64.b64encode(encode(r)).decode())
        if sha is not None: body["sha"]=sha
        for attempt in range(3):
            try:
                self.request("PUT",self.path(key),body)
                break
            except Conflict:
                # A definitive rejected write may be retried only if the same
                # object version still exists; never retry a transport error.
                _,current=self.read(key)
                if current!=sha or attempt==2: raise
                time.sleep(0.1*(attempt+1))
        got,_=self.read(key)
        need(got==r,"registry readback changed; hold")
    def allocate(self,sid):
        q=self.request("POST","/issues",{"title":"ITR session "+sid[:12],"body":"ITR-BINDING/1 "+sid})
        need(type(q.get("number")) is int and q["number"]>1,"issue allocation")
        self.check_issue({"session":sid,"issue":q["number"]})
        return q["number"]
    def check_issue(self,r):
        q=self.request("GET","/issues/"+str(r["issue"]))
        need(q.get("number")==r["issue"] and q.get("state")=="open" and "pull_request" not in q and q.get("body")=="ITR-BINDING/1 "+r["session"] and q.get("repository_url","").lower()=="https://api.github.com/repos/"+REPO.lower(),"issue provenance")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=["register","discover","pair","authorize","revoke"])
    p.add_argument("key",nargs="?"); p.add_argument("session",nargs="?")
    a=p.parse_args()
    try:
        # register has no manual code; all other commands are integration API,
        # not the normal user's interface.
        key=chrome_identity() if a.action=="register" and a.key is None else a.key
        reg=Registry(GitHub())
        fn=getattr(reg,a.action)
        args=[key] if a.action in ("register","discover") else [key,a.session]
        print(json.dumps(fn(*args),sort_keys=True))
    except (Held,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as e:
        print("ITR BINDING HELD: "+str(e),file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
