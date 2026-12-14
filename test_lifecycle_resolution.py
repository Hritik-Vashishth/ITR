"""R2 isolated research: owned workers, native reads, compact proofs, freshness."""
import errno, hashlib, hmac, http.client, http.server, json, os, pathlib, selectors, shutil, signal, sqlite3, ssl, subprocess, sys, tempfile, threading, time, unittest


def emit(name, obj): print(name, json.dumps(obj, sort_keys=True), flush=True)
def digest(b): return hashlib.sha256(b).digest()
def wire(x): return json.dumps(x,sort_keys=True,separators=(',',':')).encode()


def observe(pid):
    i=os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
    return None if i is None or i.si_pid==0 else [i.si_pid,i.si_code,i.si_status]


def members(pid):
    if sys.platform=='darwin':
        from itr_terminal import darwin_group_members
        return darwin_group_members(pid)
    if sys.platform!='linux': raise RuntimeError('unsupported inventory')
    # Linux fixture census: non-leader zombies are not live group members.
    out=set()
    for p in pathlib.Path('/proc').iterdir():
        if not p.name.isdecimal(): continue
        try: fields=(p/'stat').read_text().rsplit(')',1)[1].split()
        except (FileNotFoundError,ProcessLookupError): continue
        if int(fields[2])==pid and (fields[0]!='Z' or int(p.name)==pid): out.add(int(p.name))
    return out


def may_reconcile(platform, actual, exited, inventory, pid):
    return platform=='darwin' and actual and exited and inventory=={pid}


def supervise(mode, folder, budget=2.5, cap=4096):
    marker=folder/(mode+'.late'); ready=folder/(mode+'.ready'); start=time.monotonic(); data=bytearray(); trace=[]; reason='TIMEOUT'; containment='HELD'; p=None; sel=None; fd=None; selector_fd=None; selector_closed=False; reaped=False; closed=False; child_gone=False; injected=mode=='denied'
    try:
        p=subprocess.Popen([sys.executable,'-B',__file__,'--worker',mode,str(marker),str(ready)],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        fd=p.stdout.fileno(); sel=selectors.DefaultSelector(); selector_fd=sel.fileno(); sel.register(p.stdout,selectors.EVENT_READ); os.set_blocking(fd,False)
        while time.monotonic()-start<budget:
            if not sel.get_map():
                if observe(p.pid) is not None: reason='EXACT' if data==b'OK\n' else 'INVALID'; break
                time.sleep(.01); continue
            for k,_ in sel.select(.02):
                try: chunk=os.read(k.fd,min(1024,cap+1-len(data)))
                except BlockingIOError: continue
                if not chunk: sel.unregister(k.fileobj); continue
                data.extend(chunk[:cap-len(data)])
                if len(data)==cap: reason='OUTPUT_LIMIT'; break
            if reason=='OUTPUT_LIMIT': break
    except (OSError,RuntimeError,ValueError) as e:
        reason='CAPTURE_ERROR'; trace.append(['capture',type(e).__name__])
    finally:
        try:
            if p is not None:
                try:
                    pid=p.pid; before=observe(pid); group=members(pid); trace.append(['initial',before is not None,len(group)])
                    if pid not in group: raise RuntimeError('leader identity unconfirmed')
                    if before is None or group!={pid}:
                        os.killpg(pid,signal.SIGTERM); trace.append(['TERM','sent']); time.sleep(.05)
                    state=observe(pid); group=members(pid); trace.append(['pre_kill',state is not None,len(group)])
                    if injected: raise PermissionError(errno.EPERM,'injected denial')
                    if state is not None and group=={pid}: trace.append(['KILL','unnecessary'])
                    else:
                        try: os.killpg(pid,signal.SIGKILL); trace.append(['KILL','sent'])
                        except PermissionError as denied:
                            state=observe(pid); group=members(pid); trace.append(['KILL','EPERM',state is not None,len(group)])
                            if denied.errno!=errno.EPERM or not may_reconcile(sys.platform,True,state is not None,group,pid): raise
                            trace.append(['KILL','reconciled'])
                    until=time.monotonic()+2
                    while time.monotonic()<until:
                        state=observe(pid); group=members(pid)
                        if state is not None and group=={pid}:
                            stable=observe(pid)==state; trace.append(['final',state[1:],len(group),stable])
                            if stable: containment='VERIFIED_GROUP'; break
                        time.sleep(.01)
                except (OSError,RuntimeError,ValueError) as e:
                    trace.append(['held',type(e).__name__,getattr(e,'errno',None)])
                finally:
                    try:
                        if observe(p.pid) is None: p.kill(); trace.append(['direct','fallback'])
                        p.wait(timeout=3); reaped=True
                        try: observe(p.pid)
                        except ChildProcessError: child_gone=True
                    except (OSError,subprocess.TimeoutExpired) as e: trace.append(['reap',type(e).__name__]); containment='HELD'
        finally:
            try:
                if sel is not None: sel.close()
            finally:
                if p is not None: p.stdout.close()
                if fd is not None:
                    try: os.fstat(fd)
                    except OSError as e: closed=e.errno==errno.EBADF
                if selector_fd is not None:
                    try: os.fstat(selector_fd)
                    except OSError as e: selector_closed=e.errno==errno.EBADF
    code=p.returncode if p is not None else None
    decision='VERIFIED' if reason=='EXACT' and code==0 and containment=='VERIFIED_GROUP' and reaped and child_gone and closed and selector_closed else 'HELD'
    return dict(mode=mode,capture=reason,containment=containment,admission=decision,trace=trace,reaped=reaped,post_reap_echild=child_gone,pipe_ebadf=closed,selector_ebadf=selector_closed,retained=len(data),ready=ready.exists(),exit=code,ns=int((time.monotonic()-start)*1e9))


# Native HTTPS fixture and explicit read-only owner WAN probe.
def read(c,path,context,cache=None,cap=128,token=None):
    hdr={'User-Agent':'ITR-R2','Accept':'application/vnd.github+json'}
    if token: hdr['Authorization']='Bearer '+token
    bound=cache is not None and cache[:2]==(context,path) and isinstance(cache[2],str) and bool(cache[2]) and digest(cache[3])==cache[4]
    if bound: hdr['If-None-Match']=cache[2]
    try:
        c.request('GET',path,headers=hdr); r=c.getresponse(); status=r.status; etag=r.getheader('ETag')
        if status==304:
            r.read()  # 304 has no body; finalize the response before reuse.
            return ('CACHE' if bound and (etag is None or etag==cache[2]) else 'HELD_CACHE'),status,cache if bound and (etag is None or etag==cache[2]) else None
        if status in (429,503) or (status==403 and r.getheader('X-RateLimit-Remaining')=='0'): return 'HELD_RATE',status,None
        if status!=200: return 'HELD_STATUS',status,None
        n=r.getheader('Content-Length')
        if n is not None and (not n.isdecimal() or int(n)>cap): return 'HELD_SIZE',status,None
        body=r.read(cap+1)
        if len(body)>cap or (n is not None and len(body)!=int(n)): return 'HELD_BODY',status,None
        return 'BODY',status,(context,path,etag,body,digest(body))
    except (OSError,http.client.HTTPException): return 'HELD_IO',0,None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*_): pass
    def do_GET(self):
        code=429 if self.path=='/rate' else 503 if self.path=='/busy' else 302 if self.path=='/redirect' else 304 if self.path=='/cache' and self.headers.get('If-None-Match')=='"v2"' else 200
        body=b'x'*256 if self.path=='/large' else b'fresh' if code==200 else b''
        self.send_response(code); self.send_header('Content-Length',str(len(body))); self.send_header('ETag','"v2"'); self.end_headers()
        if body: self.wfile.write(body)


def wan():
    if os.environ.get('ITR_R2_WAN')!='1': return {'status':'NOT_REQUESTED'}
    token=os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
    if not token:
        try:
            p=subprocess.run(['gh','auth','token','--hostname','github.com'],capture_output=True,timeout=5,check=True,text=True); token=p.stdout.strip()
        except (OSError,subprocess.SubprocessError): return {'status':'HELD_AUTH'}
    if not token: return {'status':'HELD_AUTH'}
    path='/repos/Hritik-Vashishth/JDX/issues/1'; ctx=('api.github.com',digest(token.encode())); c=http.client.HTTPSConnection('api.github.com',timeout=5); rows=[]; cache=None
    try:
        for _ in range(2):
            t=time.monotonic_ns(); dec,status,new=read(c,path,ctx,cache,65536,token); rows.append([dec,status,time.monotonic_ns()-t]);
            if dec not in ('BODY','CACHE'): break
            try:
                obj=json.loads(new[3]); valid=obj['number']==1 and obj['repository_url']=='https://api.github.com/repos/Hritik-Vashishth/JDX'
            except (ValueError,KeyError,TypeError): valid=False
            if not valid: return {'status':'HELD_IDENTITY','rows':rows}
            cache=new
        return {'status':'VERIFIED_READS' if len(rows)==2 and all(x[0] in ('BODY','CACHE') for x in rows) else 'HELD','rows':rows}
    finally: c.close()


# RFC 9162 domain-separated tree and compact consistency proof.
def leaf(x): return digest(b'\x00'+x)
def node(a,b): return digest(b'\x01'+a+b)
def split(n): return 1<<((n-1).bit_length()-1)
def root(xs):
    if not xs: return digest(b'')
    if len(xs)==1: return leaf(xs[0])
    k=split(len(xs)); return node(root(xs[:k]),root(xs[k:]))
def oracle(xs):
    level=list(map(leaf,xs))
    while len(level)>1: level=[node(level[i],level[i+1]) if i+1<len(level) else level[i] for i in range(0,len(level),2)]
    return level[0] if level else digest(b'')
def proof(m,xs,complete=True):
    if m==len(xs): return [] if complete else [root(xs)]
    k=split(len(xs))
    return proof(m,xs[:k],complete)+[root(xs[k:])] if m<=k else proof(m-k,xs[k:],False)+[root(xs[:k])]
def verify(m,n,old,new,p):
    if not 0<m<=n or any(len(x)!=32 for x in [old,new,*p]): return False
    if m==n: return not p and old==new
    f,s=m-1,n-1
    while f&1: f>>=1; s>>=1
    if f==0: a=b=old
    else:
        if not p: return False
        a=b=p[0]; p=p[1:]
    for x in p:
        if s==0: return False
        if f&1 or f==s:
            a=node(x,a); b=node(x,b)
            while f and not f&1: f>>=1; s>>=1
        else: b=node(b,x)
        f>>=1; s>>=1
    return s==0 and a==old and b==new


KEY=b'public-r2-fixture-key'
def signed(epoch,nonce,route='fixture',issued=10,expires=20):
    x=[epoch,nonce,route,issued,expires]; return x,hmac.digest(KEY,wire(x),'sha256')
def store(path):
    db=sqlite3.connect(path); db.execute('PRAGMA synchronous=FULL'); db.execute('CREATE TABLE IF NOT EXISTS used(nonce TEXT PRIMARY KEY)'); db.commit(); return db
def pin(db): return root([wire(x) for x in db.execute('SELECT nonce FROM used ORDER BY nonce')])
def admit(db,expected,epoch,request,now=15):
    x,mac=request
    if not hmac.compare_digest(hmac.digest(KEY,wire(x),'sha256'),mac): return 'HELD_MAC',expected
    e,n,r,i,t=x
    if e!=epoch or r!='fixture' or not i<=now<t: return 'HELD_CONTEXT',expected
    db.execute('BEGIN IMMEDIATE')
    try:
        if expected is None or pin(db)!=expected: return 'HELD_PIN',expected
        if db.execute('SELECT 1 FROM used WHERE nonce=?',(n,)).fetchone(): return 'HELD_REPLAY',expected
        db.execute('INSERT INTO used VALUES(?)',(n,)); new=pin(db); db.commit(); return 'ADMITTED',new
    finally:
        if db.in_transaction: db.rollback()


class Tests(unittest.TestCase):
    def test_lifecycle(self):
        self.assertTrue(all(hasattr(os,x) for x in ('waitid','WNOWAIT','WEXITED','WNOHANG')))
        controls=[('darwin',True,True,{7},True),('darwin',True,True,{7,8},False),('darwin',True,False,{7},False),('darwin',True,True,None,False),('darwin',False,True,{7},False),('linux',True,True,{7},False),('darwin',True,True,{8},False),('darwin',True,True,set(),False)]
        for plat,actual,exited,group,want in controls: self.assertEqual(may_reconcile(plat,actual,exited,group,7),want)
        with tempfile.TemporaryDirectory() as d:
            folder=pathlib.Path(d); rows=[]
            for mode in ('ok','flood','tree','closed','denied','bad_exit','invalid'):
                r=supervise(mode,folder); rows.append(r); emit('WORKER_R2',r)
            time.sleep(5); markers=[(folder/(m+'.late')).exists() for m in ('tree','closed')]; emit('MARKERS',markers)
            self.assertEqual([r['capture'] for r in rows],['EXACT','OUTPUT_LIMIT','TIMEOUT','TIMEOUT','TIMEOUT','EXACT','INVALID']); self.assertEqual([r['containment'] for r in rows],['VERIFIED_GROUP']*4+['HELD']+['VERIFIED_GROUP']*2); self.assertEqual([r['admission'] for r in rows],['VERIFIED']+['HELD']*6); self.assertEqual(rows[5]['exit'],7); self.assertTrue(all(r['reaped'] and r['post_reap_echild'] and r['pipe_ebadf'] and r['selector_ebadf'] for r in rows)); self.assertTrue(rows[2]['ready'] and rows[3]['ready']); self.assertFalse(any(markers)); self.assertEqual(rows[1]['retained'],4096); emit('PREDICATE_CONTROLS',len(controls))
    def test_native(self):
        exe=shutil.which('openssl')
        if not exe: self.skipTest('existing openssl unavailable')
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); (p/'conf').write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n'); subprocess.run([exe,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(p/'conf'),'-keyout',str(p/'key'),'-out',str(p/'cert')],check=True,capture_output=True,timeout=20)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'cert',p/'key'); s=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler); s.socket=ctx.wrap_socket(s.socket,server_side=True); t=threading.Thread(target=s.serve_forever,daemon=True); t.start(); client=ssl.create_default_context(cafile=str(p/'cert')); c=http.client.HTTPSConnection('127.0.0.1',s.server_port,context=client,timeout=3); rows=[]
            try:
                dec,status,cache=read(c,'/cache','a'); self.assertEqual(dec,'BODY'); rows.append([dec,status]); sock=c.sock
                for context,entry,want in [('a',cache,'CACHE'),('b',cache,'BODY'),('a',(*cache[:3],b'tampered',cache[4]),'BODY'),('a',(cache[0],cache[1],None,cache[3],cache[4]),'BODY')]:
                    dec,status,_=read(c,'/cache',context,entry); rows.append([dec,status]); self.assertEqual(dec,want); self.assertIs(c.sock,sock)
                for path,want in [('/rate','HELD_RATE'),('/busy','HELD_RATE'),('/redirect','HELD_STATUS'),('/large','HELD_SIZE')]:
                    c.close(); dec,status,_=read(c,path,'a'); rows.append([dec,status]); self.assertEqual(dec,want)
            finally: c.close(); s.shutdown(); s.server_close(); t.join(5)
        emit('NATIVE_R2',{'rows':rows,'persistent_exact_socket':True}); emit('WAN_R2',wan())
    def test_merkle(self):
        xs=[wire(['r2',i]) for i in range(33)]; count=mutations=0; maxlen=0
        for n in range(1,33):
            new=oracle(xs[:n]); self.assertEqual(root(xs[:n]),new)
            for m in range(1,n):
                old=oracle(xs[:m]); p=proof(m,xs[:n]); self.assertTrue(verify(m,n,old,new,p)); count+=1; maxlen=max(maxlen,len(p))
                for bad in ([bytes([p[0][0]^1])+p[0][1:],*p[1:]],p[:-1],p+[digest(b'extra')]): self.assertFalse(verify(m,n,old,new,bad)); mutations+=1
                self.assertFalse(verify(m,n,old,digest(b'wrong'),p)); mutations+=1
        self.assertTrue(verify(32,32,root(xs[:32]),root(xs[:32]),[])); self.assertFalse(verify(0,32,b'',root(xs[:32]),[])); emit('MERKLE_R2',dict(pairs=count,mutations=mutations,max_nodes=maxlen,root_parity=32))
    def test_freshness(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'used'; db=store(path); old=pin(db); db.close(); backup=path.with_suffix('.old'); shutil.copyfile(path,backup); db=store(path); rows=[]; q=signed('e2','n')
            for request,now,expected,want in [(signed('e1','n'),15,old,'HELD_CONTEXT'),(signed('e2','n','other'),15,old,'HELD_CONTEXT'),(q,9,old,'HELD_CONTEXT'),(q,20,old,'HELD_CONTEXT'),((q[0],b'bad'),15,old,'HELD_MAC'),(q,15,None,'HELD_PIN'),(q,15,old,'ADMITTED')]:
                got,new=admit(db,expected,'e2',request,now); self.assertEqual(got,want); rows.append(got)
            current=new; db.close(); db=store(path); got,_=admit(db,current,'e2',q); self.assertEqual(got,'HELD_REPLAY'); rows.append(got); db.close(); shutil.copyfile(backup,path); db=store(path); got,_=admit(db,current,'e2',q); self.assertEqual(got,'HELD_PIN'); rows.append(got); got,_=admit(db,old,'e2',q); self.assertEqual(got,'ADMITTED'); rows.append('JOINT_ROLLBACK_ADMITTED'); db.close()
        emit('FRESHNESS_R2',rows)

if __name__=='__main__':
    if len(sys.argv)==5 and sys.argv[1]=='--worker':
        mode,marker,ready=sys.argv[2:]
        if mode in ('tree','closed'):
            subprocess.Popen([sys.executable,'-B',__file__,'--worker','descendant',marker,ready],stdout=subprocess.DEVNULL if mode=='closed' else None,stderr=subprocess.DEVNULL if mode=='closed' else None)
            if mode=='closed': os.close(1); os.close(2)
            time.sleep(9)
        elif mode=='descendant':
            signal.signal(signal.SIGTERM,signal.SIG_IGN); pathlib.Path(ready).write_text('ready'); time.sleep(5); pathlib.Path(marker).write_text('late'); sys.exit(0)
        elif mode=='flood':
            while True: os.write(1,b'x'*1024)
        elif mode=='denied': time.sleep(9)
        elif mode=='bad_exit': print('OK'); sys.exit(7)
        elif mode=='invalid': print('BAD')
        else: print('OK')
        sys.exit(0)
    unittest.main(verbosity=2)
