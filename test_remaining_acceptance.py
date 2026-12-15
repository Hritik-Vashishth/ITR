#!/usr/bin/env python3
"""Direct remaining-gate probes. Never installs, launches soak or mutates runtime."""
import argparse, base64, contextlib, hashlib, http.client, http.server, io, json, math, os, pathlib, platform, random, resource, signal, socket, sqlite3, ssl, statistics, subprocess, sys, tempfile, threading, time
PIN='1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301'
REPO='hritik-vashishth/jdx';ISSUE=1
# Known immutable receipt digests, independently reconstructed in previous audits.
WAN_WORK=(('calibration',7740739579,'06f79adb5a7655f797e57bdc87c192b85caa6f9c9b76181584071bb87d98aa75',2536),('holdout',7749318364,'2760a2d16279af3322d63b922b87798d9f95c6e18706d99989c92cbfcfc0bf3a',3521))
sha=lambda b:hashlib.sha256(b).hexdigest()
def check(x,label):
    if not x:raise ValueError(label)
def emit(label,obj):print(label,json.dumps(obj,sort_keys=True,separators=(',',':')),flush=True)
def eligible(p):return p.is_file() and sha(p.read_bytes())==PIN
def scope_probes(terminal):
    # Bounded, controlled commands only. An escaping child exits by its own fixed timer.
    # No signal is ever addressed to a PID not owned and retained by capture_bytes.
    with tempfile.TemporaryDirectory(prefix='itr-remaining-supervision-') as tmp:
        root=pathlib.Path(tmp);ready=root/'ready';done=root/'done'
        child_code='import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text("ready"); time.sleep(1.5); pathlib.Path(sys.argv[2]).write_text("done")'
        parent_code='import pathlib,subprocess,sys,time; p=subprocess.Popen([sys.executable,"-I","-B","-c",sys.argv[1],sys.argv[2],sys.argv[3]],start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); end=time.monotonic()+1; r=pathlib.Path(sys.argv[2]);\nwhile not r.exists() and time.monotonic()<end: time.sleep(.01)\nassert r.exists()'
        buf=io.BytesIO();t=time.monotonic()
        try:
            rc=terminal.capture_bytes([sys.executable,'-I','-B','-c',parent_code,child_code,str(ready),str(done)],buf,lambda b:None,limit=1024,timeout=3)
            capture='RETURNED'; reason=None
        except terminal.CaptureHeld as e:
            capture='HELD'; rc=e.code; reason=e.reason
        elapsed=time.monotonic()-t
        escaped_survived=ready.exists() and not done.exists()
        deadline=time.monotonic()+3
        while not done.exists() and time.monotonic()<deadline:time.sleep(.025)
        check(done.exists(),'bounded escape fixture self-exit marker missing')
        # Child writes marker immediately before normal exit; not an attestation of PID reaping.
        emit('G04_ESCAPE',dict(capture=capture,exit=rc,reason=reason,elapsed_s=round(elapsed,4),escaped_active_after_capture=escaped_survived,self_exit_marker=True,gate='HELD',scope='bounded owned fixture only; no general escaped descendant isolation'))
        # Actual fixed allocation, no unbounded memory workload. Capture is output bounded,
        # but its API does not provide a memory/RSS ceiling or live resource accounting.
        code='import resource,sys; a=bytearray(48*1024*1024); a[::4096]=b"x"*(len(a)//4096); print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)'
        buf=io.BytesIO();rc=terminal.capture_bytes([sys.executable,'-I','-B','-c',code],buf,lambda b:None,limit=1024,timeout=4)
        rss=int(buf.getvalue().strip());rss_bytes=rss if sys.platform=='darwin' else rss*1024
        check(rc==0 and rss_bytes>=48*1024*1024,'owned memory fixture')
        emit('G04_RSS',dict(exit=rc,allocation_bytes=48*1024*1024,peak_child_rss_bytes=rss_bytes,capture_rss_limit=False,gate='HELD',scope='fixed direct child; not a whole-tree cap'))
    # Contract forbids calling this a complete gate when escape/RSS/revocation are unimplemented.
    emit('G04',dict(status='HELD',reason='arbitrary descendant isolation, live authorization revocation and process-tree RSS not enforced by packaged capture; do not use as sandbox'))

class CountConnection(http.client.HTTPSConnection):
    connects=0
    def connect(self):
        super().connect();self.connects+=1
class Borrowed:
    """Suppress only per-request close during read-only experimental session."""
    def __init__(self,conn):self.conn=conn
    def __getattr__(self,key):return getattr(self.conn,key)
    def close(self):pass
def alarm(signum,frame):raise TimeoutError('paired session deadline')
def read_one(runtime,transport,token,make,reuse,work):
    stage,cid,expected,size=work;connections=[]
    def new():
        c=make();connections.append(c);return c
    c=new() if reuse else None
    client=runtime.Native(token,connection=(lambda:Borrowed(c)) if reuse else new)
    start=time.monotonic_ns();old=signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,20)
    try:
        client.verify_repo(REPO);out=io.BytesIO()
        transport.retrieve(REPO,ISSUE,cid,out,client.comment,lambda _:None,receipt_check=lambda r:check(r.get('sha256')==expected and r.get('transfer')==transport.identity(REPO,ISSUE,expected),'receipt pin/route'))
        raw=out.getvalue();check((len(raw),sha(raw))==(size,expected),'exact response')
        check(client.requests==3,'three known receipt GETs')
        return dict(ns=time.monotonic_ns()-start,requests=client.requests,connects=sum(q.connects for q in connections),bytes=len(raw),sha256=sha(raw))
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)
        for q in connections:q.close()
def summarize(rows):
    # Predeclared criterion: stage-local median ratio <=0.90 and exact one-sided
    # sign test of >10% benefit p<=.05; no individual ratio >1.10 for admission.
    out={}
    for phase in ('calibration','holdout'):
        rr=[x['reuse']['ns']/x['fresh']['ns'] for x in rows if x['stage']==phase]
        n=len(rr);wins=sum(x<.9 for x in rr)
        p=sum(math.comb(n,k) for k in range(wins,n+1))/2**n
        out[phase]=dict(n=n,median_ratio=round(statistics.median(rr),5),max_ratio=round(max(rr),5),benefit_wins=wins,p=round(p,8),admit=(statistics.median(rr)<=.9 and p<=.05 and max(rr)<=1.10))
    return out,all(v['admit'] for v in out.values())
def pairs(runtime,transport,token,make,work,detail,scope):
    rng=random.Random(7749318364);rows=[]
    for stage,n in [('calibration',30),('holdout',10)]:
        item=next(x for x in work if x[0]==stage)
        for k in range(n):
            order=['fresh','reuse'];rng.shuffle(order);row={'stage':stage,'n':k,'order':order,'receipt':item[1]}
            try:
                for arm in order:row[arm]=read_one(runtime,transport,token,make,arm=='reuse',item)
            except Exception as e:
                row['held']=type(e).__name__;detail.write(json.dumps(row,sort_keys=True)+'\n');detail.flush()
                emit('G05',dict(scope=scope,status='HELD',completed=len(rows),failure=type(e).__name__,no_auto_retry=True,optimization='WITHHELD'));return False
            detail.write(json.dumps(row,sort_keys=True)+'\n');detail.flush();rows.append(row)
    stats,admit=summarize(rows)
    fresh=sum(x['fresh']['connects'] for x in rows);reuse=sum(x['reuse']['connects'] for x in rows)
    emit('G05',dict(scope=scope,status='QUALIFIED_PAIRED_READS',pairs=len(rows),gets=3*2*len(rows),fresh_connects=fresh,reuse_connects=reuse,threshold=stats,measured_candidate='ELIGIBLE_FOR_REVIEW' if admit else 'WITHHELD',runtime_changed=False,no_auto_retry=True))
    return True
@contextlib.contextmanager
def local_fixture(transport):
    with tempfile.TemporaryDirectory(prefix='itr-remaining-tls-') as tmp:
        r=pathlib.Path(tmp);cert=r/'cert.pem';key=r/'key.pem';conf=r/'openssl.cnf'
        conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n')
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(key),'-out',str(cert)],capture_output=True,check=True,timeout=15)
        store={};work=[]
        for stage,data in [('calibration',bytes([65])*384),('holdout',random.Random(7749318364).randbytes(1536))]:
            h=sha(data);ident=transport.identity(REPO,ISSUE,h)
            def add(body,index):
                cid=len(store)+101;store[cid]=body;return cid
            cid,got=transport.send(REPO,ISSUE,io.BytesIO(data),add,ident);check(got==h,'fixture identity');work.append((stage,cid,h,len(data)))
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*a):pass
            def do_GET(self):
                if self.headers.get('Authorization')!='Bearer fixture-token':self.send_error(401);return
                if self.path=='/repos/'+REPO:obj=dict(full_name=REPO,private=True,visibility='private')
                elif self.path.startswith('/repos/'+REPO+'/issues/comments/'):
                    cid=int(self.path.rsplit('/',1)[1]);obj=dict(id=cid,issue_url='https://api.github.com/repos/'+REPO+'/issues/1',body=store[cid])
                else:self.send_error(404);return
                body=json.dumps(obj,separators=(',',':')).encode();self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
        s=http.server.ThreadingHTTPServer(('127.0.0.1',0),H);s.daemon_threads=True
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);s.socket=ctx.wrap_socket(s.socket,server_side=True)
        thread=threading.Thread(target=s.serve_forever,daemon=True);thread.start()
        client=ssl.create_default_context(cafile=str(cert))
        try:yield work,lambda:CountConnection('localhost',s.server_port,timeout=4,context=client)
        finally:s.shutdown();s.server_close();thread.join(timeout=2)
def route_parity(transport):
    # Actual earlier legacy route, no POST. Subprocess credential remains in environment.
    import itr_v2
    results=[]
    for stage,cid,h,size in WAN_WORK:
        out=io.BytesIO()
        try:
            itr_v2.retrieve(REPO,ISSUE,cid,out,receipt_check=lambda r:check(r.get('sha256')==h and r.get('transfer')==transport.identity(REPO,ISSUE,h),'legacy receipt pin/route'))
            check((len(out.getvalue()),sha(out.getvalue()))==(size,h),'legacy exact bytes')
        except Exception as e:
            emit('G08',dict(status='HELD',failure=type(e).__name__,completed=results));return False
        results.append(dict(receipt=cid,bytes=size,sha256=h))
    emit('G08',dict(status='TWO_READ_ROUTES_VERIFIED',legacy=results,native='same receipts in paired WAN cohort',writes=0,scope='existing gh auth and native GH_TOKEN; no independent credential/trust or fresh remote write qualification'))
    return True
def main():
    p=argparse.ArgumentParser();p.add_argument('package',type=pathlib.Path);p.add_argument('--detail',type=pathlib.Path,required=True);p.add_argument('--wan',action='store_true');a=p.parse_args()
    q=a.package.resolve();check(eligible(q),'package pin');sys.path.insert(0,str(q))
    import itr_terminal as terminal,itr_finalization as runtime,itr_transport as transport
    check(str(q) in terminal.__file__ and str(q) in runtime.__file__,'package imports')
    emit('ENV',dict(os=platform.system(),machine=platform.machine(),python=sys.version.split()[0],openssl=ssl.OPENSSL_VERSION,package=PIN))
    scope_probes(terminal)
    with a.detail.open('x') as detail:
        with local_fixture(transport) as (work,make):local_ok=pairs(runtime,transport,'fixture-token',make,work,detail,'loopback verified TLS')
        wan_ok=False;routes_ok=False
        if a.wan:
            token=os.environ.get('GH_TOKEN')
            if not token:emit('WAN',dict(status='HELD',reason='existing GH_TOKEN unavailable'))
            else:
                wan_ok=pairs(runtime,transport,token,lambda:CountConnection('api.github.com',timeout=4,context=ssl.create_default_context()),WAN_WORK,detail,'authorized read-only private GitHub')
                if wan_ok:routes_ok=route_parity(transport)
        else:emit('WAN',dict(status='HELD',reason='no authenticated WAN in this environment'))
    emit('SUMMARY',dict(local_pair_pass=local_ok,wan_pair_pass=wan_ok,legacy_read_parity=routes_ok,detail_bytes=a.detail.stat().st_size,detail_sha256=sha(a.detail.read_bytes()),supervision='HELD',endurance=False))
    return 0 if local_ok and (not a.wan or (wan_ok and routes_ok)) else 2
if __name__=='__main__':raise SystemExit(main())
