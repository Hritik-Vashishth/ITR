"""Outstanding Linux WAN cohort only; reuse exact frozen policy and known targets."""
import base64,hashlib,io,json,os,pathlib,platform,shutil,signal,ssl,subprocess,sys,tempfile,time
PIN='8c062476e887adcda1b9f0bfe1ad9ba0e584fb0a922b7b2ace86367302260ee8'
REPO='Hritik-Vashishth/ITR'
TARGET='Hritik-Vashishth/JDX'
PINS={'candidate.pyz':('3db509669a5df61a8c3f543201b45391841e08ca',PIN),'test_remaining_acceptance.py':('fefcb8f62c3e4995fd7a8933b03bf97fbff42fb5','8699e81e9604889ae68d00536fe2e9048480ce5f5d80c2aee88c8ee9abba7068')}
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def fetch(gh,work):
    for name,(blob,digest) in PINS.items():
        obj=json.loads(subprocess.check_output([gh,'api','--hostname','github.com',f'repos/{REPO}/git/blobs/{blob}'],timeout=90))
        need(obj['encoding']=='base64' and obj['sha']==blob,'blob context')
        data=base64.b64decode(''.join(obj['content'].split()),validate=True)
        need(len(data)==obj['size'] and sha(data)==digest and hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==blob,'blob integrity')
        (work/name).write_bytes(data)
def measure(runtime,transport,prior,token,make,reuse,work):
    stage,cid,expected,size=work;connections=[]
    def new():
        c=make();connections.append(c);return c
    start=time.monotonic_ns();old=signal.signal(signal.SIGALRM,prior.alarm);signal.setitimer(signal.ITIMER_REAL,20)
    try:
        with runtime.Native(token,connection=new,reuse_reads=reuse) as client:
            client.verify_repo(prior.REPO);out=io.BytesIO()
            transport.retrieve(prior.REPO,prior.ISSUE,cid,out,client.comment,lambda _:None,receipt_check=lambda r:prior.check(r.get('sha256')==expected and r.get('transfer')==transport.identity(prior.REPO,prior.ISSUE,expected),'receipt pin/route'))
            raw=out.getvalue();need((len(raw),sha(raw))==(size,expected),'response')
            need(client.requests==3,'GET count')
            return dict(ns=time.monotonic_ns()-start,requests=client.requests,connects=sum(q.connects for q in connections),bytes=len(raw),sha256=sha(raw))
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)
def main():
    need(sys.platform=='linux','actual Linux required')
    gh=shutil.which('gh');need(gh,'existing gh required')
    token=os.environ.get('GH_TOKEN') or subprocess.check_output([gh,'auth','token','--hostname','github.com'],timeout=30).decode().strip()
    need(token,'existing authorized GitHub credential required')
    os.umask(0o077);work=pathlib.Path(tempfile.mkdtemp(prefix='ITR-Linux-WAN-',dir=pathlib.Path.home()));print('Evidence:',work,flush=True)
    fetch(gh,work);pkg=work/'candidate.pyz';sys.path.insert(0,str(work));sys.path.insert(0,str(pkg))
    import itr_finalization as runtime, itr_transport as transport, test_remaining_acceptance as prior
    need(str(pkg) in runtime.__file__ and str(pkg) in transport.__file__,'actual package imports')
    prior.read_one=lambda runtime,transport,token,make,reuse,work:measure(runtime,transport,prior,token,make,reuse,work)
    orig=prior.emit
    def emit(label,obj):
        if label=='G05':obj=dict(obj,runtime_changed=True)
        orig(label,obj)
    prior.emit=emit
    # Only previously held Linux WAN. No POST benchmark.
    detail=work/'pairs.jsonl';log=work/'receipt.txt'
    import contextlib
    with log.open('x') as f,contextlib.redirect_stdout(f):
        print(json.dumps(dict(platform=platform.platform(),python=sys.version.split()[0],package_sha256=PIN,historical_replay=False)),flush=True)
        with detail.open('x') as d:
            ok=prior.pairs(runtime,transport,token,lambda:prior.CountConnection('api.github.com',timeout=4,context=ssl.create_default_context()),prior.WAN_WORK,d,'Linux changed runtime authorized private GitHub GET')
        print(json.dumps(dict(complete=ok,raw_sha256=sha(detail.read_bytes()),default='fresh',production_admission=False)),flush=True)
    print(log.read_text(),end='')
    files=[('receipt.txt',log.read_bytes()),('pairs.jsonl',detail.read_bytes())]
    frame=json.dumps(dict(schema='ITR-ABSOLUTE-CLOSURE-EVIDENCE/1',files=[dict(name=n,bytes=len(b),sha256=sha(b)) for n,b in files]),sort_keys=True,separators=(',',':')).encode()+b'\n'+b''.join(b for _,b in files)
    payload=work/'evidence.itr';payload.write_bytes(frame);digest=sha(frame)
    # Existing full legacy relay with screening, explicit private route and durable journal,
    # not the 8192-byte scoped wrapper. Exact package is pinned above.
    cmd=[sys.executable,'-I','-B',str(pkg),'legacy']
    env=dict(os.environ,GH_TOKEN=token)
    proc=subprocess.run(cmd+['relay','--source','file:'+str(payload),'--destination','github:'+TARGET+'#1','--reviewed','--expected-sha256',digest,'--directory',str(work/'recovery')],capture_output=True,env=env)
    (work/'delivery.stdout').write_bytes(proc.stdout);(work/'delivery.stderr').write_bytes(proc.stderr)
    print(proc.stdout.decode('utf-8','replace'),end='');need(proc.returncode==0,'delivery held; no blind retry')
    import re
    ids=re.findall(rb'^Receipt: https://github\.com/Hritik-Vashishth/JDX/issues/1#issuecomment-([0-9]+)\s*$',proc.stdout,re.M|re.I)
    need(len(set(ids))==1,'receipt identity')
    result=subprocess.check_output(cmd+['fetch','--repo',TARGET,'--issue','1','--comment',ids[0].decode()],env=env)
    need(result==frame,'byte-exact remote reconstruction')
    print('AUTO-ITR VERIFIED',ids[0].decode(),digest,flush=True)
    return 0 if ok else 2
if __name__=='__main__':raise SystemExit(main())
