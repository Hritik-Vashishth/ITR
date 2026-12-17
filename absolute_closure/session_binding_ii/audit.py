"""Read-only independent reconstruction of the three Phase I owner receipts."""
import base64, hashlib, json, subprocess
REPO="Hritik-Vashishth/ITR-BRIDGE"
REPO_ID=1499559998
OWNER=82317308
BRANCH="itr-session-binding-v1"
DIGEST="e2e5a713a34adc3e53f2c9d9f7a1618e166e887b5db08598c065b1b77b6525a0"
RECEIPTS={5:7796798450,6:7796798438,7:7796798414}

class Held(Exception): pass
def need(x,msg):
    if not x: raise Held(msg)

def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,"duplicate JSON key")
        d[k]=v
    return d

def parse(b): return json.loads(b,object_pairs_hook=unique)
def gh(path):
    return parse(subprocess.check_output(["gh","api","--hostname","github.com","repos/"+REPO+path],timeout=30))
def sha(b): return hashlib.sha256(b).hexdigest()
def blob(b): return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()

def record(doc,issue,ident,header):
    need(doc.get("id")==ident and doc.get("issue_url","").lower()==("https://api.github.com/repos/"+REPO+"/issues/"+str(issue)).lower(),"comment route/ID")
    need(doc.get("user",{}).get("id")==OWNER and doc.get("author_association")=="OWNER","comment author")
    h,sep,b=doc.get("body","").partition("\n")
    need(sep and h==header,"comment header")
    return parse(b)

def reconstruct(get,issue,receipt):
    d=record(get("/issues/comments/"+str(receipt)),issue,receipt,"ITR/2 RECEIPT")
    need(set(d)=={"bytes","last","parts","sha256","transfer"} and d["parts"]==1 and d["bytes"]==73 and d["sha256"]==DIGEST,"pinned receipt schema")
    need(type(d["last"]) is int and 0<d["last"]<receipt,"part ID")
    p=record(get("/issues/comments/"+str(d["last"])),issue,d["last"],"ITR/2 PART")
    need(set(p)=={"base64","index","previous","sha256","transfer"} and p["index"]==1 and p["previous"] is None,"part schema")
    raw=base64.b64decode(p["base64"],validate=True)
    transfer=sha(json.dumps([REPO.lower(),issue,sha(raw)]).encode())
    need(len(raw)==d["bytes"] and sha(raw)==p["sha256"]==d["sha256"] and transfer==d["transfer"]==p["transfer"],"byte/route integrity")
    return raw,transfer,d["last"]

def audit(get=gh):
    repo=get("")
    need(repo.get("id")==REPO_ID and repo.get("private") is True and repo.get("full_name","").lower()==REPO.lower(),"private bridge identity")
    outputs={}
    for issue,receipt in RECEIPTS.items():
        raw,transfer,part=reconstruct(get,issue,receipt)
        outputs[issue]=(raw,transfer,part)
    need(len({x[0] for x in outputs.values()})==1 and len({x[1] for x in outputs.values()})==3,"cross-channel identity")
    # Read the registry from a pinned immutable tree, not a moving branch.
    tree=get("/git/trees/"+BRANCH+"?recursive=1")
    need(tree.get("truncated") is False,"registry tree incomplete")
    matched={}
    for e in tree["tree"]:
        if not e["path"].startswith("binding/v1/") or e["type"]!="blob": continue
        b=get("/git/blobs/"+e["sha"])
        need(b["encoding"]=="base64" and b["sha"]==e["sha"],"registry blob metadata")
        raw=base64.b64decode("".join(b["content"].split()),validate=True)
        need(blob(raw)==e["sha"],"registry blob integrity")
        r=parse(raw)
        if r["issue"] not in RECEIPTS: continue
        n=r["issue"]
        need(n not in matched and r["state"]=="revoked" and r["revision"]>=3,"registry revocation")
        q=get("/issues/"+str(n))
        need(q["number"]==n and q["body"]=="ITR-BINDING/1 "+r["session"] and q["repository_url"].lower()==("https://api.github.com/repos/"+REPO).lower(),"issue provenance")
        matched[n]=e["sha"]
    need(set(matched)==set(RECEIPTS),"revocation coverage")
    for n,receipt in RECEIPTS.items():
        print(json.dumps({"receipt":receipt,"part":outputs[n][2],"issue":n,"bytes":73,"sha256":DIGEST,"transfer":outputs[n][1],"registry_blob":matched[n],"revoked":True,"verification":"PASS"},sort_keys=True))
    print("PHASE_I_READ_ONLY_AUDIT_PASS",tree["sha"])
if __name__=="__main__": audit()
