"""Fresh Absolute Closure delta, lossless evidence via existing ITR/2 relay."""
import base64, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, zipfile
REPO="Hritik-Vashishth/ITR"
BASE="26ae9047430d5a9359a07a86137e691b0e20a3f9"
TARGET="Hritik-Vashishth/JDX"
PIN="1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301"
FILES={
"candidate.pyz":("3db509669a5df61a8c3f543201b45391841e08ca","8c062476e887adcda1b9f0bfe1ad9ba0e584fb0a922b7b2ace86367302260ee8"),
"qualify.py":("d5e31f02a4cfef3160203476137fab0c6bad67eb","e034efac1144bbc6dc546f674352c9331e6e0e1233e5c015805da5bb7930c654"),
"qualify_transport.py":("a9e5d9b5d9ab5ce182a07a9fa10321dd3724111a","bf8a7455704a7e6d08235288afed8ffe9ce298ffb1564bf6ab1db65bb5aa1dfc"),
"test_remaining_acceptance.py":("fefcb8f62c3e4995fd7a8933b03bf97fbff42fb5","8699e81e9604889ae68d00536fe2e9048480ce5f5d80c2aee88c8ee9abba7068")}
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,**kw): return subprocess.run(args,check=True,**kw)
def fetch(gh,work):
    for name,(blob,digest) in FILES.items():
        print("Fetching",name,flush=True)
        obj=json.loads(run([gh,"api","--hostname","github.com",f"repos/{REPO}/git/blobs/{blob}"],capture_output=True,timeout=90).stdout)
        need(obj["encoding"]=="base64" and obj["sha"]==blob,"blob context")
        b=base64.b64decode("".join(obj["content"].split()),validate=True)
        need(len(b)==obj["size"] and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==blob and sha(b)==digest,"blob digest")
        (work/name).write_bytes(b)
def bundle(files):
    manifest=[dict(name=n,bytes=len(b),sha256=sha(b)) for n,b in files]
    return json.dumps(dict(schema="ITR-ABSOLUTE-CLOSURE-EVIDENCE/1",files=manifest),sort_keys=True,separators=(",",":")).encode()+b"\n"+b"".join(b for _,b in files)
def unpack(raw):
    header,body=raw.split(b"\n",1); m=json.loads(header)
    need(m["schema"]=="ITR-ABSOLUTE-CLOSURE-EVIDENCE/1","schema")
    result=[];pos=0
    for f in m["files"]:
        n=f["bytes"];b=body[pos:pos+n];pos+=n
        need(len(b)==n and sha(b)==f["sha256"],"component digest")
        result.append((f["name"],b))
    need(pos==len(body),"trailing bytes")
    return result
def main():
    need(sys.platform=="darwin","owner Mac only")
    os.umask(0o077)
    gh=shutil.which("gh");need(gh,"GitHub CLI unavailable")
    old=pathlib.Path.home()/"ITR-R2-SPECIALIST-8Hs6ls7u"
    candidates=[p for p in old.glob("*.pyz") if p.is_file() and not p.is_symlink() and sha(p.read_bytes())==PIN]
    need(bool(candidates),"retained specialist package unavailable")
    pkg=candidates[0].resolve()
    work=pathlib.Path(tempfile.mkdtemp(prefix="ITR-Closure-Full-",dir=pathlib.Path.home()))
    print("Evidence:",work,flush=True)
    fetch(gh,work)
    env=dict(os.environ)
    if not env.get("GH_TOKEN"):
        env["GH_TOKEN"]=run([gh,"auth","token","--hostname","github.com"],capture_output=True,timeout=30).stdout.decode().strip()
    log=work/"receipt.txt"; pairs=work/"pairs.jsonl"
    with log.open("xb") as f:
        f.write(("ITR ABSOLUTE CLOSURE DELTA / "+BASE+"\nG09_WINDOWS=DEFERRED G10=HELD HISTORICAL_REPLAY=false\n").encode());f.flush()
        q=subprocess.run([sys.executable,"-I","-B",str(work/"qualify.py"),str(work/"candidate.pyz")],stdout=f,stderr=subprocess.STDOUT,env=env).returncode
        f.write(f"DELTA_TEST_EXIT={q}\n".encode());f.flush()
        t=subprocess.run([sys.executable,"-B",str(work/"qualify_transport.py"),str(work/"candidate.pyz"),"--detail",str(pairs),"--wan"],stdout=f,stderr=subprocess.STDOUT,env=env).returncode
        f.write(f"TRANSPORT_EXIT={t}\n".encode());f.flush();os.fsync(f.fileno())
    print("Qualification exits:",q,t,flush=True)
    files=[("receipt.txt",log.read_bytes())]
    if pairs.is_file():files.append(("pairs.jsonl",pairs.read_bytes()))
    else:print("HELD: paired records absent; failure evidence retained",flush=True)
    raw=bundle(files);need(unpack(raw)==files,"local reconstruction")
    payload=work/"evidence.itr";payload.write_bytes(raw)
    digest=sha(raw)
    print("Full evidence bytes:",len(raw),"SHA256:",digest,flush=True)
    cmd=[sys.executable,"-I","-B",str(pkg),"legacy"]
    journal=work/"recovery"
    # Explicit reviewed-file relay retains screening, private destination checks,
    # compression, multipart reconstruction and durable journal; no scoped cap.
    result=subprocess.run(cmd+["relay","--source","file:"+str(payload),"--destination","github:"+TARGET+"#1","--reviewed","--expected-sha256",digest,"--directory",str(journal)],capture_output=True,env=env)
    (work/"delivery.stdout").write_bytes(result.stdout);(work/"delivery.stderr").write_bytes(result.stderr)
    print(result.stdout.decode("utf-8","replace"),end="",flush=True)
    need(result.returncode==0,"delivery held; retain journal, do not blindly retry")
    ids=re.findall(rb"^Receipt: https://github\.com/Hritik-Vashishth/JDX/issues/1#issuecomment-([0-9]+)\s*$",result.stdout,re.M|re.I)
    need(len(set(ids))==1,"receipt identity held")
    cid=ids[0].decode()
    remote=run(cmd+["fetch","--repo",TARGET,"--issue","1","--comment",cid],capture_output=True,env=env).stdout
    need(remote==raw and unpack(remote)==files,"remote reconstruction mismatch")
    (work/"verified.json").write_text(json.dumps(dict(receipt=cid,sha256=digest,bytes=len(raw),exact=True,qualification_exit=q,transport_exit=t)))
    print("AUTO-ITR VERIFIED",cid,"byte-exact full evidence",flush=True)
    return 0 if q==t==0 and pairs.is_file() else 2
if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        f=[("receipt.txt",b"x"*100000+b"\n\x00\xff"),("pairs.jsonl",b"{}\n"*10000)]
        b=bundle(f);need(unpack(b)==f,"roundtrip")
        try:unpack(b[:-1])
        except RuntimeError:pass
        else:raise RuntimeError("truncation not rejected")
        print("Lossless framing self-test PASS",len(b))
    else:raise SystemExit(main())
