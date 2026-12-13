"""Isolated Continuum lab. Synthetic data, local processes and loopback TLS only."""
import concurrent.futures, hashlib, hmac, http.client, http.server, json, os, pathlib, random, shutil, socket, sqlite3, ssl, statistics, subprocess, sys, tempfile, threading, time, unittest

KEY=b'continuum-fixture-key'

def digest(fields):
    return hmac.new(KEY,json.dumps(fields,separators=(',',':')).encode(),hashlib.sha256).hexdigest()

def bounded(mode,budget,auth=lambda:True,cancel=lambda:False):
    start=time.monotonic(); deadline=start+budget
    if not auth() or cancel(): return ['HELD_PRE',None,0,False]
    p=subprocess.Popen([sys.executable,'-B',__file__,'--worker',mode],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    outcome='HELD_ERROR'
    try:
        while True:
            if not auth() or cancel(): outcome='HELD_CANCEL_AUTH'; break
            remaining=deadline-time.monotonic()
            if remaining<=0: outcome='HELD_TIMEOUT'; break
            try: out,err=p.communicate(timeout=min(.025,remaining))
            except subprocess.TimeoutExpired: continue
            if time.monotonic()>=deadline: outcome='HELD_TIMEOUT'
            elif not auth() or cancel(): outcome='HELD_CANCEL_AUTH'
            elif p.returncode==0 and out==b'VERIFIED\n' and not err: outcome='VERIFIED'
            else: outcome='HELD_RESULT'
            break
    finally:
        if p.poll() is None: p.kill()
        p.communicate()
    return [outcome,p.returncode,round((time.monotonic()-start)*1e9),p.poll() is not None]

def dbopen(path):
    db=sqlite3.connect(path,timeout=10,isolation_level=None)
    db.execute('PRAGMA journal_mode=DELETE'); db.execute('PRAGMA synchronous=FULL')
    return db

def witness(path):
    db=dbopen(path); db.execute('CREATE TABLE IF NOT EXISTS anchors(seq INTEGER PRIMARY KEY, prev TEXT NOT NULL, root TEXT NOT NULL)'); return db

def advance(db,expected,root):
    db.execute('BEGIN IMMEDIATE')
    try:
        last=db.execute('SELECT seq,root FROM anchors ORDER BY seq DESC LIMIT 1').fetchone() or (0,'genesis')
        if last!=expected: db.rollback(); return False
        db.execute('INSERT INTO anchors VALUES(?,?,?)',(last[0]+1,last[1],root)); db.commit(); return True
    except BaseException: db.rollback(); raise

def chain(states):
    out=[]; prev='genesis'
    for i,state in enumerate(states,1):
        row=[i,prev,state]; prev=digest(['state',row]); out.append([row,prev])
    return out

def anchored(rows,db):
    if not isinstance(rows,list) or not 1<=len(rows)<=3: return False
    try:
        expected=chain(['QUEUED','UNCERTAIN','VERIFIED'][:len(rows)])
        if rows!=expected: return False
        anchors=db.execute('SELECT seq,prev,root FROM anchors ORDER BY seq').fetchall()
        return anchors==[(r[0][0],r[0][1],r[1]) for r in expected]
    except (TypeError,ValueError,sqlite3.DatabaseError): return False

def nonce_db(path):
    db=dbopen(path); db.execute('CREATE TABLE IF NOT EXISTS admitted(scope TEXT, nonce TEXT, proof TEXT, PRIMARY KEY(scope,nonce))'); return db

def consume(db,scope,nonce,proof,authorized,crash=None):
    if authorized is not True or not hmac.compare_digest(proof,digest(['nonce',scope,nonce])): return False
    db.execute('BEGIN IMMEDIATE')
    try:
        cur=db.execute('INSERT OR IGNORE INTO admitted VALUES(?,?,?)',(scope,nonce,proof))
        if cur.rowcount!=1: db.rollback(); return False
        if crash=='before': os._exit(73)
        db.commit()
        if crash=='after': os._exit(73)
        return True
    except BaseException: db.rollback(); raise

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args): pass
    def do_GET(self):
        _,nd,size=self.path.split('/'); size=int(size)
        self.connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,int(nd))
        header=('HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n'%size).encode(); self.connection.sendall(header); self.connection.sendall(b'x'*size)

class Tests(unittest.TestCase):
    def test_deadlines(self):
        rows=[]
        for mode,budget,expected in [('ok',3,'VERIFIED'),('blocked',.4,'HELD_TIMEOUT'),('bad',3,'HELD_RESULT'),('drip',.4,'HELD_TIMEOUT')]:
            result=bounded(mode,budget); self.assertEqual(result[0],expected); self.assertTrue(result[3]); rows.append([mode,*result])
        start=time.monotonic(); r=bounded('blocked',3,cancel=lambda:time.monotonic()-start>.2); self.assertEqual(r[0],'HELD_CANCEL_AUTH'); self.assertTrue(r[3]); rows.append(['cancel',*r])
        start=time.monotonic(); r=bounded('blocked',3,auth=lambda:time.monotonic()-start<.2); self.assertEqual(r[0],'HELD_CANCEL_AUTH'); self.assertTrue(r[3]); rows.append(['revoke',*r])
        r=bounded('ok',3,auth=lambda:False); self.assertEqual(r,['HELD_PRE',None,0,False]); rows.append(['denied',*r]); print('DEADLINES',json.dumps(rows))
    def test_witness(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); (p/'local').mkdir(); (p/'witness').mkdir(); w=p/'witness'/'anchor.db'; db=witness(w); rows=chain(['QUEUED','UNCERTAIN','VERIFIED']); local=p/'local'/'state.json'
            for i,r in enumerate(rows):
                expected=(i,rows[i-1][1] if i else 'genesis'); self.assertTrue(advance(db,expected,r[1])); local.write_text(json.dumps(rows[:i+1])); self.assertTrue(anchored(json.loads(local.read_text()),db))
                if i==0:
                    db.close(); shutil.copyfile(w,p/'old.db'); db=witness(w)
            self.assertFalse(advance(db,(1,rows[0][1]),'conflict'))
            local.write_text(json.dumps(rows[:1])); self.assertFalse(anchored(json.loads(local.read_text()),db))
            db.close(); db=witness(w); self.assertFalse(anchored(rows[:1],db)); self.assertFalse(anchored(rows[:2],db)); self.assertTrue(anchored(rows,db)); db.close()
            shutil.copyfile(p/'old.db',w); db=witness(w); self.assertTrue(anchored(rows[:1],db)); db.close()
        print('WITNESS',json.dumps({'advances':3,'stale_cas_rejected':1,'stale_prefix_rejected':3,'current_reopen':1,'joint_rollback_accepts':True}))
    def test_nonce_durability(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); path=p/'nonce.db'; scope='actor/epoch1/repo/issue'; nonce='n'; proof=digest(['nonce',scope,nonce]); db=nonce_db(path); db.close(); shutil.copyfile(path,p/'old.db')
            def contender(_):
                db=nonce_db(path)
                try: return consume(db,scope,nonce,proof,True)
                finally: db.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool: count=sum(pool.map(contender,range(32)))
            self.assertEqual(count,1); self.assertFalse(contender(0)); rows=[]
            for phase in ('before','after'):
                proc=subprocess.run([sys.executable,'-B',__file__,'--nonce-child',str(path),phase],timeout=10); self.assertEqual(proc.returncode,73); db=nonce_db(path); pr=digest(['nonce',scope,phase]); admitted=consume(db,scope,phase,pr,True); self.assertEqual(admitted,phase=='before'); rows.append([phase,proc.returncode,admitted]); db.close()
            db=nonce_db(path); self.assertFalse(consume(db,scope,'bad','0'*64,True)); self.assertFalse(consume(db,scope,'bad',digest(['nonce',scope,'bad']),False)); self.assertEqual(db.execute('SELECT count(*) FROM admitted').fetchone()[0],3); self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); db.close()
            shutil.copyfile(p/'old.db',path); self.assertTrue(contender(0))
        print('NONCE_DURABILITY',json.dumps({'contenders':32,'admitted':count,'restart_replay_rejected':1,'crashes':rows,'invalid_rejected':2,'restored_db_accepts_replay':True}))
    def test_transport_selection(self):
        openssl=shutil.which('openssl')
        if not openssl: self.skipTest('existing openssl unavailable')
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); config=p/'conf'; config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n')
            subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(config),'-keyout',str(p/'key'),'-out',str(p/'cert')],check=True,capture_output=True,timeout=20)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'cert',p/'key'); client=ssl.create_default_context(cafile=str(p/'cert'))
            srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler); srv.daemon_threads=True; srv.socket=ctx.wrap_socket(srv.socket,server_side=True); thread=threading.Thread(target=srv.serve_forever,daemon=True); thread.start(); rows=[]; rng=random.Random(7674970026)
            def stage(label,sizes):
                for block in range(3):
                    cells=[(s,n) for s in sizes for n in (0,1)]; rng.shuffle(cells)
                    for size,nd in cells:
                        c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=client,timeout=5); times=[]
                        try:
                            c.connect(); sock=c.sock
                            for i in range(4):
                                t=time.monotonic_ns(); c.request('GET',f'/{nd}/{size}'); resp=c.getresponse(); data=resp.read(); times.append(time.monotonic_ns()-t); self.assertEqual((resp.status,data),(200,b'x'*size)); self.assertIs(c.sock,sock)
                        finally: c.close()
                        rows.append([label,block,size,nd,times])
            def median(label,size,nd): return statistics.median(t for r in rows if r[0]==label and r[2]==size and r[3]==nd for t in r[4][1:])
            try:
                stage('train',(256,4096)); train=[median('train',s,1)/median('train',s,0) for s in (256,4096)]; candidate=all(x<=.9 for x in train)
                stage('holdout',(768,8192)); held=[median('holdout',s,1)/median('holdout',s,0) for s in (768,8192)]; admitted=candidate and all(x<=.9 for x in held)
            finally: srv.shutdown(); srv.server_close(); thread.join(5)
            self.assertEqual(len(rows),24); print('TRANSPORT_SELECTION',json.dumps({'rows':rows,'train_ratios':train,'holdout_ratios':held,'candidate':candidate,'admitted_fixture_only':admitted}))

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--worker':
        mode=sys.argv[2]
        if mode=='blocked':
            a,b=socket.socketpair(); a.recv(1)
        elif mode=='drip':
            for _ in range(100): print('partial',flush=True); time.sleep(.05)
        else: print('VERIFIED' if mode=='ok' else 'BAD')
        sys.exit(0)
    if len(sys.argv)==4 and sys.argv[1]=='--nonce-child':
        scope='actor/epoch1/repo/issue'; phase=sys.argv[3]; db=nonce_db(sys.argv[2]); consume(db,scope,phase,digest(['nonce',scope,phase]),True,phase); sys.exit(99)
    unittest.main(verbosity=2)
