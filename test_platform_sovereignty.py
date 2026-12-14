"""Phase IV synthetic research, no ambient credentials or remote effects."""
import concurrent.futures, contextlib, errno, hashlib, hmac, json, os, pathlib, shutil, signal, socket, sqlite3, ssl, struct, subprocess, sys, tempfile, threading, time, unittest


def emit(k,v): print(k,json.dumps(v,sort_keys=True),flush=True)
def wire(v): return json.dumps(v,sort_keys=True,separators=(',',':')).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,**kw): return subprocess.run(args,timeout=15,capture_output=True,**kw)
def resource_worker(mode,path):
    import resource
    if mode=='cpu':
        resource.setrlimit(resource.RLIMIT_CPU,(1,2)); signal.signal(signal.SIGXCPU,signal.SIG_DFL)
        while True: pass
    resource.setrlimit(resource.RLIMIT_FSIZE,(4096,4096)); signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
    with open(path,'wb',buffering=0) as f:
        f.write(b'x'*4096)
        try: f.write(b'y')
        except OSError as e:
            if e.errno==errno.EFBIG: sys.exit(74)
    sys.exit(75)

# Fresh local routes: one Unix socketpair and one certificate-verified TLS socketpair.
# A symmetric fixture credential is scoped to one route; no production credentials.
KEYS={r:('phase-iv-public-fixture-'+r).encode() for r in ('unix','tls')}
def packet(route,body,key):
    b=wire([route,body]); mac=hmac.digest(key,b,'sha256'); return struct.pack('!I',len(b))+mac+b

def receive(s,deadline,n):
    b=bytearray()
    while len(b)<n:
        left=deadline-time.monotonic()
        if left<=0: raise TimeoutError('budget')
        s.settimeout(left); x=s.recv(n-len(b))
        if not x: raise EOFError('short')
        b.extend(x)
    return bytes(b)

def read_packet(s,route,deadline,key):
    try:
        n=struct.unpack('!I',receive(s,deadline,4))[0]
        if n>1024: return 'HELD_SIZE'
        mac=receive(s,deadline,32); b=receive(s,deadline,n)
        if key is None or not hmac.compare_digest(mac,hmac.digest(key,b,'sha256')): return 'HELD_AUTH'
        x=json.loads(b)
        if not isinstance(x,list) or len(x)!=2 or x[0]!=route: return 'HELD_ROUTE'
        return 'VERIFIED' if x[1]=='fixture' else 'HELD_BODY'
    except (ValueError,EOFError,TimeoutError,OSError): return 'HELD_IO'

def certs(p,exe):
    conf=p/'conf'; conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n')
    assert run([exe,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(p/'tls.key'),'-out',str(p/'tls.crt')]).returncode==0
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); server.load_cert_chain(p/'tls.crt',p/'tls.key'); client=ssl.create_default_context(cafile=str(p/'tls.crt')); return server,client

def exchange(route,data,key,contexts,delay=False):
    a,b=socket.socketpair(); a.settimeout(3); b.settimeout(3); errors=[]
    def send():
        try:
            with a:
                if route=='tls':
                    with contexts[0].wrap_socket(a,server_side=True) as t:
                        if delay: time.sleep(.25)
                        t.sendall(data)
                else:
                    if delay: time.sleep(.25)
                    a.sendall(data)
        except OSError as e: errors.append(type(e).__name__)
    t=threading.Thread(target=send); t.start()
    try:
        with b:
            if route=='tls':
                with contexts[1].wrap_socket(b,server_hostname='localhost') as c: result=read_packet(c,route,time.monotonic()+.15,key)
            else: result=read_packet(b,route,time.monotonic()+.15,key)
    finally: t.join(4)
    assert not t.is_alive(); return result,errors

# Real asymmetric signatures; keys are temporary and in the same trust domain.
def make_key(p,name,exe):
    private=p/(name+'.key'); public=p/(name+'.pub')
    assert run([exe,'genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(private)]).returncode==0
    os.chmod(private,0o600)
    assert run([exe,'pkey','-in',str(private),'-pubout','-out',str(public)]).returncode==0
    return private,public

def sign(p,exe,key,record):
    f=p/'msg'; f.write_bytes(wire(record)); s=p/'sig'; assert run([exe,'dgst','-sha256','-sign',str(key),'-out',str(s),str(f)]).returncode==0; return s.read_bytes()

def check(p,exe,pin,record,sig,keys):
    if pin is None: return 'HELD_PIN'
    if len(record)!=5 or record[0]!='fixture' or record[1]!=pin[0] or record[2]!=pin[1]+1 or record[3]!=pin[2]: return 'HELD_CONTEXT'
    if record[1] not in keys: return 'HELD_KEY'
    f=p/'msg'; f.write_bytes(wire(record)); s=p/'sig'; s.write_bytes(sig)
    return 'VERIFIED' if run([exe,'dgst','-sha256','-verify',str(keys[record[1]]),'-signature',str(s),str(f)]).returncode==0 else 'HELD_SIGNATURE'

def db(path,mode):
    d=sqlite3.connect(path,timeout=5); actual=d.execute('PRAGMA journal_mode='+mode).fetchone()[0]; assert actual.upper()==mode
    d.execute('PRAGMA synchronous=FULL'); d.execute('CREATE TABLE IF NOT EXISTS claims(id TEXT PRIMARY KEY, digest TEXT)'); d.commit(); return d

def claim(path,mode,barrier):
    with contextlib.closing(db(path,mode)) as d:
        barrier.wait(timeout=10); d.execute('BEGIN IMMEDIATE'); old=d.execute('SELECT digest FROM claims WHERE id=?',('same',)).fetchone()
        if old is not None: d.rollback(); return 'ALREADY'
        d.execute('INSERT INTO claims VALUES(?,?)',('same','digest')); d.commit(); return 'ADMITTED'

class Tests(unittest.TestCase):
    def test_execution(self):
        if sys.platform not in ('linux','darwin'): self.fail('HELD unsupported platform')
        import resource
        with tempfile.TemporaryDirectory() as d:
            f=pathlib.Path(d)/'bounded'; start=time.monotonic_ns(); a=run([sys.executable,'-B',__file__,'--resource','file',str(f)]); b=run([sys.executable,'-B',__file__,'--resource','cpu',str(f)])
            self.assertEqual(a.returncode,74); self.assertEqual(f.stat().st_size,4096); self.assertIn(b.returncode,(-signal.SIGXCPU,-signal.SIGKILL))
            emit('EXECUTION_IV',dict(platform=sys.platform,file_exit=a.returncode,file_bytes=f.stat().st_size,cpu_exit=b.returncode,elapsed_ns=time.monotonic_ns()-start,waitid=hasattr(os,'waitid'),rss='HELD',windows='NOT_EXECUTED',scope='owned direct workers'))
    def test_communication(self):
        exe=shutil.which('openssl'); self.assertIsNotNone(exe,'HELD openssl unavailable')
        with tempfile.TemporaryDirectory() as d:
            ctx=certs(pathlib.Path(d),exe); rows=[]
            for route in ('unix','tls'):
                key=KEYS[route]; other=KEYS['tls' if route=='unix' else 'unix']; good=packet(route,'fixture',key)
                cases=[(good,key,False,'VERIFIED'),(packet(route,'fixture',other),key,False,'HELD_AUTH'),(packet('other','fixture',key),key,False,'HELD_ROUTE'),(struct.pack('!I',1025),key,False,'HELD_SIZE'),(good[:-1],key,False,'HELD_IO'),(good,None,False,'HELD_AUTH'),(good,key,True,'HELD_IO'),(packet(route,'wrong',key),key,False,'HELD_BODY')]
                for i,(data,key,delay,want) in enumerate(cases):
                    got,errors=exchange(route,data,key,ctx,delay); self.assertEqual(got,want); rows.append([route,i,got,errors])
            emit('COMMUNICATION_IV',dict(rows=rows,remote_requests=0,credential='synthetic',deadline_scope='post handshake frame read'))
    def test_trust(self):
        exe=shutil.which('openssl'); self.assertIsNotNone(exe,'HELD openssl unavailable')
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); a,ap=make_key(p,'a',exe); b,bp=make_key(p,'b',exe); pin=['a',7,sha(b'old')]; record=['fixture','a',8,pin[2],sha(b'new')]; sig=sign(p,exe,a,record); keys={'a':ap,'b':bp}; rows=[]
            cases=[(pin,record,sig,keys,'VERIFIED'),(None,record,sig,keys,'HELD_PIN'),(pin,['other',*record[1:]],sig,keys,'HELD_CONTEXT'),(pin,record,sig,{},'HELD_KEY'),(pin,record,bytes([sig[0]^1])+sig[1:],keys,'HELD_SIGNATURE'),(pin,record,sign(p,exe,b,record),keys,'HELD_SIGNATURE'),(pin,[*record[:4],sha(b'fork')],sig,keys,'HELD_SIGNATURE'),(['a',8,record[4]],record,sig,keys,'HELD_CONTEXT'),(['b',7,pin[2]],record,sig,keys,'HELD_CONTEXT')]
            for i,(anchor,r,s,k,want) in enumerate(cases): got=check(p,exe,anchor,r,s,k); self.assertEqual(got,want); rows.append([i,got])
            rotated=['fixture','b',9,record[4],sha(b'rotated')]; got=check(p,exe,['b',8,record[4]],rotated,sign(p,exe,b,rotated),{'b':bp}); self.assertEqual(got,'VERIFIED'); rows.append([9,got]); self.assertEqual(check(p,exe,pin,record,sig,keys),'VERIFIED')
            emit('TRUST_IV',dict(rows=rows,algorithm='RSA-2048 SHA256',signature_bytes=len(sig),rotation='caller pinned',joint_old_pin_replay='VERIFIED',independent_external_anchor=False))
    def test_persistence(self):
        rows=[]
        with tempfile.TemporaryDirectory() as d:
            for mode in ('DELETE','WAL'):
                path=pathlib.Path(d)/mode
                with contextlib.closing(db(path,mode)) as x: actual=x.execute('PRAGMA journal_mode').fetchone()[0]
                barrier=threading.Barrier(8)
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(lambda _:claim(path,mode,barrier),range(8)))
                self.assertEqual(results.count('ADMITTED'),1); self.assertEqual(results.count('ALREADY'),7)
                with contextlib.closing(db(path,mode)) as x:
                    page=x.execute('PRAGMA page_count').fetchone()[0]; self.assertEqual(x.execute('PRAGMA max_page_count='+str(page)).fetchone()[0],page)
                    try: x.execute('INSERT INTO claims VALUES(?,?)',('full','x'*100000)); x.commit(); self.fail('expected SQLITE_FULL')
                    except sqlite3.DatabaseError as e: self.assertEqual(e.sqlite_errorcode,sqlite3.SQLITE_FULL); x.rollback(); full=e.sqlite_errorname
                    self.assertEqual(x.execute('SELECT * FROM claims').fetchall(),[('same','digest')]); integrity=x.execute('PRAGMA integrity_check').fetchone()[0]; self.assertEqual(integrity,'ok')
                with contextlib.closing(db(path,mode)) as x: self.assertEqual(x.execute('SELECT digest FROM claims').fetchone()[0],'digest')
                bad=pathlib.Path(d)/(mode+'.bad'); bad.write_bytes(b'not a database'+b'\0'*4096)
                with contextlib.closing(sqlite3.connect(bad)) as x:
                    try: x.execute('SELECT * FROM claims'); self.fail('corruption admitted')
                    except sqlite3.DatabaseError as e: self.assertEqual(e.sqlite_errorcode,sqlite3.SQLITE_NOTADB); corrupt=e.sqlite_errorname
                rows.append(dict(requested=mode,actual=actual,admitted=1,duplicates=7,full=full,corrupt=corrupt,integrity=integrity,reopen=True))
        emit('PERSISTENCE_IV',rows)

if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--resource': resource_worker(*sys.argv[2:]); sys.exit(99)
    unittest.main(verbosity=2)
