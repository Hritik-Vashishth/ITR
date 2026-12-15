"""Phase VI-R1 scoped legacy relay and isolated authenticated socket candidate."""
import argparse, base64, contextlib, hashlib, hmac, io, json, os, pathlib, re, socket, sqlite3, ssl, stat, struct, sys, tempfile, threading, time
from itr_ascension import Relay, private, locked, db, wire, digest, PROJECTS, CAP
from ascension_codec import encode, decide
from itr_ascension import admit

LIMIT=32768
ROUTES=('unix','tls')

def receive(sock,n,deadline):
    out=bytearray()
    while len(out)<n:
        remaining=deadline-time.monotonic()
        if remaining<=0: raise TimeoutError('frame deadline')
        sock.settimeout(remaining)
        chunk=sock.recv(n-len(out))
        if not chunk: raise EOFError('closed')
        out.extend(chunk)
    return bytes(out)

def packet(obj,key):
    data=wire(obj)
    if len(data)>LIMIT: raise ValueError('frame size')
    return struct.pack('!I',len(data))+hmac.digest(key,data,'sha256')+data

def read(sock,key):
    deadline=time.monotonic()+2
    n=struct.unpack('!I',receive(sock,4,deadline))[0]
    if n>LIMIT: raise ValueError('frame size')
    tag=receive(sock,32,deadline); data=receive(sock,n,deadline)
    if not hmac.compare_digest(tag,hmac.digest(key,data,'sha256')): raise ValueError('frame auth')
    return json.loads(data)

class SocketRelay(Relay):
    """Only owned socketpairs; no listening port or external receiver."""
    def __init__(self,root,contexts=None):
        super().__init__(root); self.contexts=contexts; self.errors=[]
    def exchange(self,project,route,q,fault=None,wrong_key=False):
        routeid=wire([project,route]); key=hmac.digest(self.key,routeid,'sha256')
        if route=='tls' and (self.contexts is None or self.contexts[1].verify_mode!=ssl.CERT_REQUIRED or not self.contexts[1].check_hostname): raise ValueError('verified TLS required')
        def server(s):
            r=read(s,key)
            if r['project']!=project or r['route']!=route: raise ValueError('context')
            serial=r['serial']
            if type(serial) is not int or not 0<=serial<1000000: raise ValueError('serial')
            slot=digest(wire([project,serial])); expected=r['digest']
            if not re.fullmatch('[0-9a-f]{64}',expected): raise ValueError('digest')
            if r['op']=='POST':
                frame=base64.b64decode(r['frame'],validate=True)
                tag=bytes.fromhex(r['tag']); data=admit(frame,tag,key,routeid)
                if len(data)>CAP or digest(data)!=expected: raise ValueError('payload')
                if fault=='before': return
                actual=b'conflict' if fault=='conflict' else data
                with contextlib.closing(db(self.root/'receiver.db')) as d,d:
                    d.execute('BEGIN IMMEDIATE')
                    d.execute('INSERT OR IGNORE INTO records VALUES(?,?,?,?)',(slot,digest(actual),'EFFECT',actual))
                if fault in ('after','conflict'): return
            elif r['op']!='GET': raise ValueError('operation')
            with contextlib.closing(db(self.root/'receiver.db')) as d:
                row=d.execute('SELECT digest,payload FROM records WHERE slot=?',(slot,)).fetchone()
            s.sendall(packet([slot,row[0],base64.b64encode(row[1]).decode()] if row else [slot,None,None],key))
        a,b=socket.socketpair(); a.settimeout(3); b.settimeout(3)
        def serve():
            try:
                with a:
                    if route=='tls':
                        with self.contexts[0].wrap_socket(a,server_side=True) as t: server(t)
                    else: server(a)
            except (OSError,ValueError,EOFError,TypeError,KeyError) as e: self.errors.append(type(e).__name__)
        t=threading.Thread(target=serve); t.start()
        try:
            with b:
                def client(s):
                    s.sendall(packet(q,b'wrong' if wrong_key else key)); return read(s,key)
                if route=='tls':
                    with self.contexts[1].wrap_socket(b,server_hostname='localhost') as c: return client(c)
                return client(b)
        except (OSError,ValueError,EOFError): return None
        finally:
            t.join(6)
            if t.is_alive(): raise RuntimeError('receiver cleanup held')
    def transfer(self,project,route,serial,data,*,authorized,fault=None):
        if type(authorized) is not bool or decide(authorized,True,True,False,False,False,False,False)=='DENY': return 'DENY'
        if project not in PROJECTS or route not in ROUTES or type(serial) is not int or not 0<=serial<1000000: return 'HELD_CONTEXT'
        if not isinstance(data,bytes) or len(data)>CAP: return 'HELD_SIZE'
        if fault not in (None,'before','after','conflict'): raise ValueError('fault')
        slot=digest(wire([project,serial])); expected=digest(data); routeid=wire([project,route]); key=hmac.digest(self.key,routeid,'sha256')
        with locked(self.root), contextlib.closing(db(self.root/'sender.db')) as d:
            old=d.execute('SELECT digest,state FROM records WHERE slot=?',(slot,)).fetchone()
            if old and old[0]!=expected: return 'HELD_CONFLICT'
            q=dict(project=project,route=route,serial=serial,digest=expected,op='GET')
            if old is None:
                with d: d.execute('INSERT INTO records VALUES(?,?,?,NULL)',(slot,expected,'INTENT'))
                frame=encode(data,routeid); self.posts+=1
                self.exchange(project,route,dict(q,op='POST',frame=base64.b64encode(frame).decode(),tag=hmac.digest(key,frame,'sha256').hex()),fault)
            self.reads+=1; result=self.exchange(project,route,q)
            if result is None or result==[slot,None,None]: return 'HELD_UNKNOWN'
            if result!=[slot,expected,base64.b64encode(data).decode()]: return 'HELD_CONFLICT'
            with d: d.execute('UPDATE records SET state=? WHERE slot=?',('ACKED',slot))
            return 'ALREADY_ACKED' if old and old[1]=='ACKED' else 'ACKED'

def socket_endurance(root,contexts,seconds=86400,count=1000):
    """Explicit foreground socket-fixture soak; not a production acceptance campaign."""
    if type(seconds) is not int or seconds<1 or type(count) is not int or not 1<=count<=10000: raise ValueError('bounds')
    root=private(root); start=time.monotonic()
    with locked(private(root/'campaign')):
        r=SocketRelay(root/'data',contexts)
        for i in range(count):
            p=PROJECTS[i%4]; route=ROUTES[(i//4)%2]
            if r.transfer(p,route,i,wire([p,i,'synthetic']),authorized=True) not in ('ACKED','ALREADY_ACKED'): raise ValueError('held')
            if (i+1)%100==0: print('PROGRESS',i+1,flush=True)
            target=start+seconds*(i+1)/count
            while time.monotonic()<target: time.sleep(min(1,max(0,target-time.monotonic())))
        elapsed=time.monotonic()-start
        with contextlib.closing(db(r.root/'sender.db')) as a, contextlib.closing(db(r.root/'receiver.db')) as b:
            if a.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or b.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('integrity')
        return dict(acknowledged=count,new_posts=r.posts,readbacks=r.reads,elapsed=elapsed,duration_24h=elapsed>=86400,fresh_24h=elapsed>=86400 and r.posts>=1000,scope='local-socket-fixture-only',errors=r.errors)

# The actual GitHub adapter retains its original ITR/2 wire and recovery semantics.
# Each explicit scoped send requires a reviewed hash. A held intent is never resent here.
REMOTE_CAP=8192

def scoped_db(root):
    d=sqlite3.connect(root/'scope.db',timeout=3)
    if d.execute('PRAGMA journal_mode=WAL').fetchone()[0]!='wal': d.close(); raise ValueError('journal mode')
    d.execute('PRAGMA synchronous=FULL'); return d

def open_scope(parent,repo,issue):
    if not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+',repo) or repo.split('/')[1] in ('.','..') or type(issue) is not int or not 1<=issue<=2**63-1: raise ValueError('route')
    root=pathlib.Path(tempfile.mkdtemp(prefix='scope-',dir=private(parent)))
    with contextlib.closing(scoped_db(root)) as d,d:
        d.execute('CREATE TABLE scope(repo TEXT,issue INTEGER,active INTEGER)'); d.execute('INSERT INTO scope VALUES(?,?,1)',(repo,issue)); d.execute('CREATE TABLE sends(digest TEXT PRIMARY KEY,state TEXT NOT NULL)')
    return root

def scope_state(root,close=False):
    root=private(root)
    with locked(root), contextlib.closing(scoped_db(root)) as d:
        repo,issue,active=d.execute('SELECT repo,issue,active FROM scope').fetchone()
        if close:
            with d: d.execute('UPDATE scope SET active=0')
            active=0
        return dict(repo=repo,issue=issue,active=bool(active))

def reviewed_file(path,expected):
    if not re.fullmatch('[0-9a-f]{64}',expected): raise ValueError('reviewed digest')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('regular file required')
        data=f.read(REMOTE_CAP+1)
    if not 0<len(data)<=REMOTE_CAP or digest(data)!=expected: raise ValueError('reviewed bytes mismatch or size')
    return data

def legacy_dispatch(root,repo,issue,data,expected):
    import itr_adapters
    # Existing private-repo check, screen, journal and receipt readback remain in the legacy adapter.
    journal=private(root.parent/'recovery')
    cid=itr_adapters.relay('stdin:',f'github:{repo}#{issue}',io.BytesIO(data),reviewed=True,expected_sha256=expected,directory=str(journal))
    if type(cid) is not int or cid<1: return None
    import itr_v2
    def check(receipt):
        if receipt['bytes']!=len(data) or receipt['sha256']!=expected or receipt.get('transfer')!=itr_v2.transport.identity(repo,issue,expected): raise ValueError('receipt context')
    out=io.BytesIO(); itr_v2.retrieve(repo,issue,cid,out,receipt_check=check)
    if out.getvalue()!=data: raise ValueError('receipt bytes')
    return cid,expected

def send_scope(root,path,expected,dispatch=legacy_dispatch):
    root=private(root)
    with locked(root), contextlib.closing(scoped_db(root)) as d:
        repo,issue,active=d.execute('SELECT repo,issue,active FROM scope').fetchone()
        if not active: return 'DENY'
        data=reviewed_file(path,expected)
        old=d.execute('SELECT state FROM sends WHERE digest=?',(expected,)).fetchone()
        if old: return 'ALREADY_ACKED' if old[0]=='ACKED' else 'HELD_UNKNOWN'
        with d: d.execute('INSERT INTO sends VALUES(?,?)',(expected,'INTENT'))
        # An exception or uncertain return retains intent; explicit operator reconciliation only.
        result=dispatch(root,repo,issue,data,expected)
        if not isinstance(result,tuple) or len(result)!=2 or type(result[0]) is not int or result[0]<1 or result[1]!=expected: return 'HELD_UNKNOWN'
        with d: d.execute('UPDATE sends SET state=? WHERE digest=?',('ACKED',expected))
        return 'ACKED'

def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv[:1]==['legacy']:
        import itr
        sys.argv=[sys.argv[0],*argv[1:]]
        return itr.main()
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('version'); s=sub.add_parser('open'); s.add_argument('parent',type=pathlib.Path); s.add_argument('repo'); s.add_argument('issue',type=int)
    for name in ('status','close','send'):
        s=sub.add_parser(name); s.add_argument('root',type=pathlib.Path)
        if name=='send': s.add_argument('file',type=pathlib.Path); s.add_argument('sha256'); s.add_argument('--reviewed',action='store_true',required=True)
    s=sub.add_parser('soak'); s.add_argument('root',type=pathlib.Path); s.add_argument('--cert',required=True); s.add_argument('--key',required=True); s.add_argument('--seconds',type=int,default=86400); s.add_argument('--count',type=int,default=1000); s.add_argument('--synthetic',action='store_true',required=True)
    a=p.parse_args(argv)
    try:
        if a.action=='version': print('ITR Operational Closure R1; scoped legacy / local socket research'); return 0
        if a.action=='soak':
            server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); server.load_cert_chain(a.cert,a.key); client=ssl.create_default_context(cafile=a.cert)
            print(json.dumps(socket_endurance(a.root,(server,client),a.seconds,a.count),sort_keys=True)); return 0
        if a.action=='open': print(open_scope(a.parent,a.repo,a.issue)); return 0
        if a.action in ('status','close'): print(json.dumps(scope_state(a.root,a.action=='close'),sort_keys=True)); return 0
        result=send_scope(a.root,a.file,a.sha256); print(result); return 0 if result in ('ACKED','ALREADY_ACKED') else 2
    except (OSError,ValueError,sqlite3.Error,RuntimeError) as exc:
        print('ITR HELD:',type(exc).__name__); return 2
