"""Exercise actual pinned lease runtime and zsh adapter with synthetic registry."""
import concurrent.futures, hashlib, pathlib, subprocess, sys, tempfile

HERE=pathlib.Path(__file__).resolve().parent
PKG_SHA="ff6e0c30f4e83faaf6b81cfa2f891df296de0b056e0a2c77416d6b09109bb293"
PROMPT_SHA="9af2971ca68a3bc001792a631477986ff18217ce"
def need(value,msg):
    if not value: raise RuntimeError(msg)
def verify(pkg,prompt):
    need(hashlib.sha256(pkg.read_bytes()).hexdigest()==PKG_SHA,"candidate pin")
    b=prompt.read_bytes()
    need(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==PROMPT_SHA,"adapter pin")
def run(pkg,prompt):
    verify(pkg,prompt)
    with tempfile.TemporaryDirectory(prefix="itr-binding-test-") as d:
        root=pathlib.Path(d); leases=root/"leases"; leases.mkdir(mode=0o700)
        def worker(i):
            w=root/str(i);w.mkdir(); mock=w/"registry.py"; state=w/"state"
            state.write_text("pending")
            mock.write_text("""import json,pathlib,sys,time
p=pathlib.Path(__file__).with_name('state'); state=p.read_text(); a=sys.argv[1]
if a=='revoke':
    if state=='unreachable': sys.exit(2)
    p.write_text('revoked'); sys.exit(0)
if a=='authorize' and state!='paired': sys.exit(2)
if a not in ('register','authorize'): sys.exit(2)
print(json.dumps(dict(conversation='a'*64,session='b'*64,issue=%d,expires=int(time.time())+800)))
"""%(i+10))
            test=r'''
PROMPT="TEST % "
source "$1" "$2" "$3" || exit 1
source "$4" "$5" || exit 2
itr on || exit 3
[[ "$PROMPT" == "TEST % " && -z "$ITR_R2_SCOPE" ]] || exit 4
itr send /nonexistent invalid && exit 5
print -n paired > "$6"
itr status || exit 6
[[ "$PROMPT" == "$ITR_R2_PREFIX"* && "$ITR_R2_ROUTE" == "Hritik-Vashishth/ITR-BRIDGE#$7" ]] || exit 7
print -n unreachable > "$6"
itr off && exit 8
[[ "$PROMPT" == "TEST % " && -z "$ITR_R2_SCOPE" ]] || exit 9
print -n paired > "$6"
_itr_binding_tick
[[ -z "$ITR_R2_SCOPE" && "$PROMPT" == "TEST % " ]] || exit 10
itr off || exit 11
[[ -z "$ITR_BIND_SESSION" ]] || exit 12
print SHELL_BINDING_PASS
'''
            p=subprocess.run(["zsh","-f","-c",test,"qualify",str(prompt),str(pkg),str(leases),str(HERE/"itr-binding.zsh"),str(mock),str(state),str(i+10)],capture_output=True,text=True,timeout=45)
            need(p.returncode==0 and "SHELL_BINDING_PASS" in p.stdout, f"shell {i} failed {p.returncode}: {p.stdout} {p.stderr}")
            return i
        with concurrent.futures.ThreadPoolExecutor(3) as ex: out=list(ex.map(worker,range(3)))
        print("PINNED_RUNTIME_SHELL_PASS",len(out))
if __name__=="__main__":
    run(pathlib.Path(sys.argv[1]).resolve(),pathlib.Path(sys.argv[2]).resolve())
