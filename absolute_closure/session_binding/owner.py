"""Pinned owner-side qualification; no startup, install or legacy runtime edits."""
import argparse,base64,hashlib,json,os,pathlib,subprocess,sys,tempfile
PINS={
    "binding.py":"9aed32c738280646d93fc10efe5aafe3f273d4bc",
    "itr-binding.zsh":"144fdb0716558515e014ffbcfe2173a23278b93a",
    "qualify.py":"ecc73c517a805e080b9ad086d562219bc8f7863e",
    "shell_qualify.py":"7cf57f8ead3a57eb0c99c0206b0953d6c3e03bd5",
    "README.md":"f669d34e4c2ce8e610b42f5a87ae980fa2c24797",
}
def require(x,m):
    if not x: raise RuntimeError(m)
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--rc",type=pathlib.Path,default=pathlib.Path.home()/"ITR-Revamped-RC-zanm0jo2")
    p.add_argument("--live",action="store_true")
    a=p.parse_args(); os.umask(0o077)
    rc=a.rc.resolve();pkg=rc/"candidate.pyz";prompt=rc/"itr-prompt.zsh"
    require(hashlib.sha256(pkg.read_bytes()).hexdigest()=="ff6e0c30f4e83faaf6b81cfa2f891df296de0b056e0a2c77416d6b09109bb293","retained candidate pin")
    root=pathlib.Path(tempfile.mkdtemp(prefix="ITR-Binding-I-",dir=pathlib.Path.home()))
    print("Evidence:",root,flush=True)
    for name,sha in PINS.items():
        obj=json.loads(subprocess.check_output(["gh","api","--hostname","github.com","repos/Hritik-Vashishth/ITR/git/blobs/"+sha],timeout=60))
        raw=base64.b64decode("".join(obj["content"].split()),validate=True)
        require(obj["sha"]==sha and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==sha,"source pin "+name)
        (root/name).write_bytes(raw)
    def run(name,*args):
        launcher="import runpy,sys;sys.path.insert(0,sys.argv[1]);sys.argv=sys.argv[2:];runpy.run_path(sys.argv[0],run_name='__main__')"
        result=subprocess.run([sys.executable,"-I","-B","-c",launcher,str(root),str(root/name),*map(str,args)],capture_output=True,text=True,timeout=300)
        with (root/"qualification.txt").open("a") as f: f.write(result.stdout+result.stderr+"\nEXIT "+str(result.returncode)+"\n")
        print(result.stdout,end="",flush=True)
        if result.returncode: print(result.stderr,end="",file=sys.stderr)
        require(result.returncode==0,name+" held; retained evidence")
    run("qualify.py","-v")
    run("shell_qualify.py",pkg,prompt)
    if a.live: run("qualify.py","--live",pkg)
    print("BINDING_CANDIDATE_READY",root)
    print("EXACT_BROWSER_PAIRING=HELD_PENDING_TRUSTED_ORIGIN")
    print("For disposable terminal after loading original RC and itr off:")
    print("source "+str(root/"itr-binding.zsh")+" "+str(root/"binding.py"))
if __name__=="__main__":main()
