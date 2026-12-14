"""Phase I research: POSIX group supervision, paired TLS, witnessed event custody."""
import hashlib, hmac, http.client, http.server, json, math, os, pathlib, random, selectors, shutil, signal, socket, sqlite3, ssl, statistics, subprocess, sys, tempfile, threading, time, unittest

KEY=b'sovereign-trust-public-fixture-key'
def wire(x): return json.dumps(x,separators=(',',':'),ensure_ascii=True).encode()
def sign(x): return hmac.new(KEY,wire(x),hashlib.sha256).hexdigest()

def supervise(mode,marker,timeout=1.0,limit=4096):
    start=time.monotonic(); deadline=start+timeout; data=bytearray(); peak=0
    p=subprocess.Popen([sys.executable,'-B',__file__,'--worker',mode,str(marker)],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    sel=selectors.DefaultSelector(); sel.register(p.stdout,selectors.EVENT_READ); os.set_blocking(p.stdout.fileno(),False)
    result='HELD_TIMEOUT'; escalated=False
    try:
        while time.monotonic()<deadline:
            for k,_ in sel.select(max(0,min(.025,deadline-time.monotonic()))):
                chunk=os.read(k.fd,min(1024,limit+1-len(data)))
                if not chunk: sel.unregister(k.fileobj); break
                if len(data)+len(chunk)>limit: result='HELD_OUTPUT'; break
                data.extend(chunk); peak=max(peak,len(data))
            if result=='HELD_OUTPUT': break
            if not sel.get_map() and p.poll() is not None:
                result='VERIFIED' if p.returncode==0 and data==b'OK\n' else 'HELD_RESULT'; break
    finally:
        # Group is fixture-owned; even a departed leader may leave descendants.
        if result!='VERIFIED':
            try: os.killpg(p.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            time.sleep(.05)
            try: os.killpg(p.pid,signal.SIGKILL); escalated=True
            except ProcessLookupError: pass
        p.wait(timeout=3); sel.close(); p.stdout.close()
    return dict(mode=mode,outcome=result,retained=peak,exit=p.returncode,escalated=escalated,reaped=p.poll() is not None,ns=int((time.monotonic()-start)*1e9))

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args): pass
    def do_GET(self):
        _,nd,size=self.path.split('/'); size=int(size)
        self.connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,int(nd))
        self.connection.sendall(('HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n'%size).encode()); self.connection.sendall(b'x'*size)

def gate(ratios):
    wins=sum(r<=.9 for r in ratios); n=len(ratios)
    return dict(wins=wins,n=n,median=statistics.median(ratios),p=sum(math.comb(n,i) for i in range(wins,n+1))/2**n,admit=n==8 and wins==8)

def connect(path):
    db=sqlite3.connect(path,isolation_level=None,timeout=5); db.execute('PRAGMA synchronous=FULL'); db.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, prev TEXT, kind TEXT, value TEXT, mac TEXT)'); return db

def scan(db):
    rows=db.execute('SELECT seq,prev,kind,value,mac FROM events ORDER BY seq').fetchall(); prev='genesis'; epoch=None; consumed=set()
    for i,r in enumerate(rows,1):
        seq,p,k,v,m=r
        if seq!=i or p!=prev or not hmac.compare_digest(m,sign(list(r[:4]))): raise ValueError('chain')
        if k=='epoch' and v!=epoch and v not in consumed: epoch=v; consumed.add(v)
        elif k=='nonce' and epoch is not None:
            e,n=json.loads(v)
            if e!=epoch or (e,n) in consumed: raise ValueError('nonce')
            consumed.add((e,n))
        else: raise ValueError('event')
        prev=m
    return (len(rows),prev),epoch,consumed

def append(db,pin,kind,value,crash=None):
    db.execute('BEGIN IMMEDIATE')
    try:
        root,epoch,used=scan(db)
        if root!=pin: db.rollback(); return None
        if kind=='epoch': valid=value!=epoch and value not in used
        elif kind=='nonce':
            e,n=json.loads(value); valid=e==epoch and (e,n) not in used
        else: valid=False
        if not valid: db.rollback(); return None
        f=[root[0]+1,root[1],kind,value]; m=sign(f); db.execute('INSERT INTO events VALUES(?,?,?,?,?)',(*f,m))
        if crash=='before': os._exit(73)
        db.commit()
        if crash=='after': os._exit(73)
        return (f[0],m)
    except BaseException: db.rollback(); raise

def reconcile(db,pin,expected):
    root,_,_=scan(db)
    if root==pin:
        exists=db.execute('SELECT 1 FROM events WHERE kind=? AND value=?',expected).fetchone()
        return 'ALREADY_COMMITTED' if exists else 'RETRY_UNCOMMITTED'
    row=db.execute('SELECT prev,kind,value FROM events WHERE seq=?',(root[0],)).fetchone()
    if root[0]==pin[0]+1 and row==(pin[1],*expected): return 'ADVANCE_PIN'
    return 'HELD_CONFLICT'

class Tests(unittest.TestCase):
    def test_execution(self):
        with tempfile.TemporaryDirectory() as d:
            marker=pathlib.Path(d)/'late'; rows=[]
            for mode,want in [('ok','VERIFIED'),('bad','HELD_RESULT'),('flood','HELD_OUTPUT'),('tree','HELD_TIMEOUT')]:
                r=supervise(mode,marker,timeout=3); self.assertEqual(r['outcome'],want); self.assertTrue(r['reaped']); self.assertLessEqual(r['retained'],4096); rows.append(r)
            time.sleep(4); self.assertFalse(marker.exists()); self.assertTrue(rows[-1]['escalated']); self.assertEqual(rows[-1]['retained'],6)
        print('EXECUTION',json.dumps(rows))
    def test_transport(self):
        exe=shutil.which('openssl')
        if not exe: self.skipTest('existing openssl unavailable')
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); conf=p/'conf'; conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n')
            subprocess.run([exe,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(p/'key'),'-out',str(p/'cert')],check=True,capture_output=True,timeout=20)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'cert',p/'key'); client=ssl.create_default_context(cafile=str(p/'cert')); srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler); srv.daemon_threads=True; srv.socket=ctx.wrap_socket(srv.socket,server_side=True); th=threading.Thread(target=srv.serve_forever,daemon=True); th.start(); rows=[]; decisions={}; rng=random.Random(7675733307)
            try:
                for size in (512,2048,12288):
                    ratios=[]
                    for block in range(8):
                        arms=[0,1]; rng.shuffle(arms); med={}
                        for nd in arms:
                            c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=client,timeout=5); times=[]
                            try:
                                c.connect(); sock=c.sock
                                for _ in range(3):
                                    t=time.monotonic_ns(); c.request('GET',f'/{nd}/{size}'); r=c.getresponse(); body=r.read(); times.append(time.monotonic_ns()-t); self.assertEqual((r.status,body),(200,b'x'*size)); self.assertIs(c.sock,sock)
                            finally: c.close()
                            med[nd]=statistics.median(times[1:]); rows.append([size,block,nd,times])
                        ratios.append(med[1]/med[0])
                    decisions[str(size)]=gate(ratios)
            finally: srv.shutdown(); srv.server_close(); th.join(5)
            self.assertEqual(len(rows),48); self.assertFalse(gate([1]*8)['admit']); self.assertFalse(gate([.5]*7+[1])['admit']); self.assertTrue(gate([.5]*8)['admit']); print('TRANSPORT',json.dumps(dict(rows=rows,decisions=decisions,fixture_admit=all(x['admit'] for x in decisions.values()))))
    def test_witness(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'w.db'; db=connect(path); pin=append(db,(0,'genesis'),'epoch','e1'); db.close(); shutil.copyfile(path,path.with_suffix('.old')); rows=[]
            for phase in ('before','after'):
                value=json.dumps(['e1',phase]); p=subprocess.run([sys.executable,'-B',__file__,'--crash',str(path),json.dumps(pin),value,phase],timeout=10); self.assertEqual(p.returncode,73); db=connect(path); decision=reconcile(db,pin,('nonce',value)); self.assertEqual(decision,'RETRY_UNCOMMITTED' if phase=='before' else 'ADVANCE_PIN'); pin=append(db,pin,'nonce',value) if phase=='before' else scan(db)[0]; self.assertEqual(reconcile(db,pin,('nonce',value)),'ALREADY_COMMITTED'); rows.append([phase,p.returncode,decision]); db.close()
            db=connect(path); self.assertEqual(scan(db)[0],pin); db.execute('UPDATE events SET mac=? WHERE seq=2',('0'*64,)); self.assertRaises(ValueError,scan,db); db.close(); shutil.copyfile(path.with_suffix('.old'),path); db=connect(path); old=scan(db)[0]; self.assertNotEqual(old,pin); self.assertIsNone(append(db,pin,'nonce',json.dumps(['e1','new']))); self.assertIsNotNone(append(db,old,'nonce',json.dumps(['e1','new']))); db.close()
        print('WITNESS',json.dumps(dict(interruptions=rows,corruption_rejected=True,restored_store_rejected_with_retained_pin=True,restored_pin_negative_control=True)))
    def test_epochs(self):
        with tempfile.TemporaryDirectory() as d:
            db=connect(pathlib.Path(d)/'n.db'); pin=append(db,(0,'genesis'),'epoch','e1'); v=json.dumps(['e1','n']); pin=append(db,pin,'nonce',v); self.assertIsNone(append(db,pin,'nonce',v)); pin=append(db,pin,'epoch','e2'); self.assertIsNone(append(db,pin,'nonce',json.dumps(['e1','fresh']))); self.assertIsNone(append(db,pin,'epoch','e1')); pin=append(db,pin,'nonce',json.dumps(['e2','n'])); self.assertIsNone(append(db,pin,'nonce',json.dumps(['e2','n']))); self.assertEqual(scan(db)[0],pin); self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); db.close()
        print('EPOCHS',json.dumps(dict(admitted=2,rejected=4,transitions=2)))

if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--worker':
        mode,marker=sys.argv[2:]
        if mode=='tree':
            subprocess.Popen([sys.executable,'-B',__file__,'--worker','descendant',marker]); time.sleep(10)
        elif mode=='descendant':
            signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',flush=True); time.sleep(3.5); pathlib.Path(marker).write_text('escaped'); time.sleep(10)
        elif mode=='flood':
            while True: os.write(1,b'x'*1024)
        else: print('OK' if mode=='ok' else 'BAD')
        sys.exit(0)
    if len(sys.argv)==6 and sys.argv[1]=='--crash':
        _,_,path,pin,value,phase=sys.argv; append(connect(path),tuple(json.loads(pin)),'nonce',value,phase); sys.exit(99)
    unittest.main(verbosity=2)
