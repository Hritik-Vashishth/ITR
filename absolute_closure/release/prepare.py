"""Owner-local release candidate preparation; no startup edits or remote writes."""
import base64,hashlib,json,os,pathlib,subprocess,sys,tempfile,shutil
os.umask(0o077)
root=pathlib.Path(tempfile.mkdtemp(prefix="ITR-Revamped-RC-",dir=pathlib.Path.home()))
print("Candidate directory:",root,flush=True)
def fetch(name,blob):
    obj=json.loads(subprocess.check_output(["gh","api","repos/Hritik-Vashishth/ITR/git/blobs/"+blob],timeout=90))
    raw=base64.b64decode("".join(obj["content"].split()),validate=True)
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob
    (root/name).write_bytes(raw)
fetch("owner.py","eb6e16794e5f8c6368f4222afa59f6526ae2baa0")
fetch("itr-prompt.zsh","9af2971ca68a3bc001792a631477986ff18217ce")
fetch("fixture_bridge.py","3791fb486758aacac1a2c244ad30ebec178ab4f5")
fetch("closure_bridge.py","1f915956c0fcc7da8c272768ea991a985df17ff0")
sys.path.insert(0,str(root))
import owner
for name in ("base.pyz","itr_session.py"):owner.fetch(shutil.which("gh"),name,root)
pkg=owner.build(root)
assert hashlib.sha256(pkg.read_bytes()).hexdigest()=="ff6e0c30f4e83faaf6b81cfa2f891df296de0b056e0a2c77416d6b09109bb293"
subprocess.run(["/bin/zsh","-n",str(root/"itr-prompt.zsh")],check=True)
for name in ("fixture_bridge.py","closure_bridge.py"):compile((root/name).read_bytes(),name,"exec")
(root/"leases").mkdir(mode=0o700)
# Actual lease open/status/close; no transfer, no ambient capture.
test='''PROMPT="RC_TEST % "
if (( $+functions[itr] )); then unfunction itr; fi
source "$1" "$2" "$3" || exit 1
itr on || exit 2
[[ "$PROMPT" == "$ITR_R2_PREFIX"* ]] || exit 3
[[ "$ITR_R2_ROUTE" == "Hritik-Vashishth/ITR-BRIDGE#1" ]] || exit 8
itr status || exit 4
itr off || exit 5
[[ "$PROMPT" == "RC_TEST % " ]] || exit 6
[[ -z "$ITR_R2_SCOPE" ]] || exit 7
print "PROMPT_SMOKE_PASS"
'''
subprocess.run(["/bin/zsh","-f","-c",test,"itr-smoke",str(root/"itr-prompt.zsh"),str(pkg),str(root/"leases")],check=True,timeout=120)
manifest={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file()}
(root/"release-manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2))
print("RC_READY",root)
print("source "+str(root/"itr-prompt.zsh")+" "+str(pkg)+" "+str(root/"leases"))
print("No existing installation or startup file changed.")
