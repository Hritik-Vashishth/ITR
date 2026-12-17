"""Phase II read-only owner qualification. Does not activate ITR or pair."""
import base64,hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
PINS={
"audit.py":"e0f0fe70ca261a77a34d4af199ca3da6c3fe7245",
"origin_gate.py":"f5d3098222b3e18c87c0db98efa625ff6b71d2d7",
"qualify.py":"b35889c0bad2dc561e9690158ac997f45ef13bbf",
"README.md":"8c0df74db29e5beca5ed9bb83ea2f31357d0ff8d",
}
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def main():
    os.umask(0o077)
    root=pathlib.Path(tempfile.mkdtemp(prefix="ITR-Binding-II-",dir=pathlib.Path.home()))
    print("Evidence:",root,flush=True)
    for name,sha in PINS.items():
        q=json.loads(subprocess.check_output(["gh","api","--hostname","github.com","repos/Hritik-Vashishth/ITR/git/blobs/"+sha],timeout=60))
        b=base64.b64decode("".join(q["content"].split()),validate=True)
        need(q["sha"]==sha and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==sha,"blob pin "+name)
        (root/name).write_bytes(b)
    def run(name,*args,expected=0):
        launch="import runpy,sys;sys.path.insert(0,sys.argv[1]);sys.argv=sys.argv[2:];runpy.run_path(sys.argv[0],run_name='__main__')"
        p=subprocess.run([sys.executable,"-I","-B","-c",launch,str(root),str(root/name),*args],capture_output=True,text=True,timeout=240)
        with (root/"qualification.txt").open("a") as f: f.write(p.stdout+p.stderr+"\nEXIT "+str(p.returncode)+"\n")
        print(p.stdout,end="",flush=True)
        if p.stderr: print(p.stderr,end="",file=sys.stderr)
        need(p.returncode==expected,name+" held; evidence retained")
    run("audit.py")
    if shutil.which("openssl"):
        run("qualify.py","-v")
    else: print("SYNTHETIC_PROOF_CONTROLS_HELD_NO_EXISTING_OPENSSL")
    run("origin_gate.py",expected=2)
    print("NO_RUNTIME_CHANGE; NO_LIVE_ORIGIN_PROVIDER; ACTUAL_CONVERSATIONS=0/3")
if __name__=="__main__": main()
