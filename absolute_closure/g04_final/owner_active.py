"""Active gate qualification, no deferred-gate or historical cohort replay."""
import argparse,base64,hashlib,json,os,pathlib,re,shutil,subprocess,sys,tempfile,zipfile
REPO="Hritik-Vashishth/ITR";TARGET="Hritik-Vashishth/JDX"
BASE_SHA="7eb9a83b4ecf64cf3e6b20abb676a38d75064745b29f4625091498d9a6d31d87"
SPECIALIST_SHA="1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301"
BLOBS={"base.pyz":"cfddaee26f94e6e9bf8cdd81d32a696ff5928877","itr_session.py":"95ff82f97e40ae161fd20f92489811a416486900","test_authorization.py":"5084a1b4ffb032a17a2ad888c5db83875cb4dd74","qualify_g04.py":"868cd60cf29aa0c5377198022271e12ae588bf83","linux_wan_only.py":"a84cf64ccfec623c97663f9542cc1d36df1d3f44"}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def fetch(gh,name,work):
    blob=BLOBS[name]
    print("Fetching",name,flush=True)
    obj=json.loads(subprocess.check_output([gh,"api","--hostname","github.com",f"repos/{REPO}/git/blobs/{blob}"],timeout=90))
    need(obj["encoding"]=="base64" and obj["sha"]==blob,"blob context "+name)
    b=base64.b64decode("".join(obj["content"].split()),validate=True)
    need(len(b)==obj["size"] and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==blob,"blob integrity "+name)
    (work/name).write_bytes(b)
    return b
def build(work):
    src=work/"base.pyz";need(sha(src.read_bytes())==BASE_SHA,"base candidate SHA256")
    with zipfile.ZipFile(src) as z:
        need(len(set(z.namelist()))==len(z.namelist()),"duplicate archive entries")
        files={n:z.read(n) for n in z.namelist() if n!="MANIFEST.json"}
        need(json.loads(z.read("MANIFEST.json"))=={n:sha(b) for n,b in files.items()},"base manifest")
    files["itr_session.py"]=(work/"itr_session.py").read_bytes()
    for n in ("itr_session.py","itr_terminal.py","itr_cgroup.py"):
        compile(files[n],n,"exec")
    files["MANIFEST.json"]=json.dumps({n:sha(b) for n,b in files.items()},sort_keys=True,separators=(",",":")).encode()+b"\n"
    p=work/"candidate.pyz"
    with zipfile.ZipFile(p,"x",compression=zipfile.ZIP_STORED) as z:
        for n,b in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;z.writestr(i,b)
    return p
def test_run(args,log,env,timeout):
    try:return subprocess.run(args,stdout=log,stderr=subprocess.STDOUT,env=env,timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        log.write(b"\nHELD: qualification subprocess timeout\n");return 124
def deliver(work,pkg,gh,env):
    log=work/"receipt.txt";raw=log.read_bytes();digest=sha(raw)
    print(raw.decode("utf-8","replace"),end="",flush=True)
    cmd=[sys.executable,"-I","-B",str(pkg),"legacy"]
    proc=subprocess.run(cmd+["relay","--source","file:"+str(log),"--destination","github:"+TARGET+"#1","--reviewed","--expected-sha256",digest,"--directory",str(work/"recovery")],capture_output=True,env=env)
    (work/"delivery.stdout").write_bytes(proc.stdout);(work/"delivery.stderr").write_bytes(proc.stderr)
    print(proc.stdout.decode("utf-8","replace"),end="",flush=True)
    need(proc.returncode==0,"delivery held; inspect retained journal; no blind retry")
    ids=re.findall(rb"^Receipt: https://github\.com/Hritik-Vashishth/JDX/issues/1#issuecomment-([0-9]+)\s*$",proc.stdout,re.M|re.I)
    need(len(set(ids))==1,"receipt identity held")
    cid=ids[0].decode()
    remote=subprocess.check_output(cmd+["fetch","--repo",TARGET,"--issue","1","--comment",cid],env=env)
    need(remote==raw,"remote reconstruction mismatch")
    print("AUTO-ITR VERIFIED",cid,len(raw),digest,flush=True)
def main():
    p=argparse.ArgumentParser();p.add_argument("--linux-cgroup-root",type=pathlib.Path);p.add_argument("--linux-wan",action="store_true");a=p.parse_args()
    need(sys.version_info>=(3,11),"Python 3.11+ required")
    need(sys.platform in ("linux","darwin"),"Mac/Linux only")
    need(sys.platform=="linux" or not(a.linux_cgroup_root or a.linux_wan),"Linux tests require actual Linux")
    os.umask(0o077)
    gh=shutil.which("gh");need(gh,"existing GitHub CLI unavailable")
    work=pathlib.Path(tempfile.mkdtemp(prefix="ITR-Active-Gates-",dir=pathlib.Path.home()))
    print("Evidence:",work,flush=True)
    for name in ("base.pyz","itr_session.py","test_authorization.py"):fetch(gh,name,work)
    pkg=build(work);env=dict(os.environ)
    if sys.platform=="darwin":
        old=pathlib.Path.home()/"ITR-R2-SPECIALIST-8Hs6ls7u"
        options=[p for p in old.glob("*.pyz") if p.is_file() and not p.is_symlink() and sha(p.read_bytes())==SPECIALIST_SHA]
        need(bool(options),"retained qualified relay missing")
        relay=options[0].resolve()
    else:relay=work/"base.pyz"
    for command in ("relay","fetch"):
        subprocess.run([sys.executable,"-I","-B",str(relay),"legacy",command,"--help"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=True)
    if a.linux_cgroup_root:fetch(gh,"qualify_g04.py",work)
    if a.linux_wan:fetch(gh,"linux_wan_only.py",work)
    log=work/"receipt.txt"
    with log.open("xb") as f:
        f.write((json.dumps(dict(platform=sys.platform,python=sys.version.split()[0],base=BASE_SHA,candidate_sha256=sha(pkg.read_bytes()),sources=BLOBS,receipt_parent=7762973635,historical_replay=False,G07="DEFERRED",G09="DEFERRED"),sort_keys=True)+"\n").encode());f.flush()
        auth=test_run([sys.executable,"-I","-B",str(work/"test_authorization.py"),str(pkg)],f,env,60)
        f.write(f"G04_AUTHORIZATION_DELTA_EXIT={auth}\n".encode());f.flush()
        kernel=2
        if a.linux_cgroup_root and auth==0:
            kernel=test_run([sys.executable,"-I","-B",str(work/"qualify_g04.py"),str(pkg),"--cgroup-root",str(a.linux_cgroup_root)],f,env,90)
        else:f.write(b"G04_KERNEL_HELD: no actual supported delegation or authorization tests failed\n")
        f.write(f"G04_KERNEL_EXIT={kernel}\nG04_GLOBAL=HELD_PENDING_MAC_AND_LINUX_ENFORCEMENT\nG05=HELD_PENDING_LINUX_WAN_INDEPENDENT_ADJUDICATION\nG10=HELD_PREREQUISITES\n".encode());f.flush();os.fsync(f.fileno())
    deliver(work,relay,gh,env)
    if a.linux_wan:
        # Separate receipt preserves all existing paired records and full readback.
        print("Starting outstanding Linux WAN only",flush=True)
        wan=subprocess.run([sys.executable,"-I","-B",str(work/"linux_wan_only.py")],env=env).returncode
        print("LINUX_WAN_EXIT",wan,flush=True)
    print("GLOBAL_CLOSURE=HELD; no endurance launch; inspect receipts",flush=True)
    return 2 if auth==0 else 1
if __name__=="__main__":raise SystemExit(main())
