"""Fresh isolated research; only owned POSIX workers and loopback TLS."""
import concurrent.futures, hashlib, http.client, http.server, json, os, pathlib, selectors, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time, unittest
import test_sovereign_trust as parent


def supervise(mode, marker, deny=False, wrong_identity=False, budget=2.5, cap=4096):
    start=time.monotonic(); end=start+budget; data=bytearray(); events=[]; errors=[]
    p=subprocess.Popen([sys.executable,'-B',__file__,'--worker',mode,str(marker)],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    sel=None; result='HELD_TIMEOUT'; reaped=False; closed=False; clean_group=False
    try:
        sel=selectors.DefaultSelector(); sel.register(p.stdout,selectors.EVENT_READ); os.set_blocking(p.stdout.fileno(),False)
        while time.monotonic()<end:
            if not sel.get_map():
                # EOF alone never proves absence of descendants. Only declared no-child fixtures may complete here.
                if mode in ('ok','bad'):
                    try: p.wait(timeout=max(.001,end-time.monotonic()))
                    except subprocess.TimeoutExpired: break
                    result='VERIFIED' if p.returncode==0 and data==b'OK\n' else 'HELD_RESULT'; break
                time.sleep(.01); continue
            for k,_ in sel.select(max(0,min(.025,end-time.monotonic()))):
                try: chunk=os.read(k.fd,min(1024,cap+1-len(data)))
                except BlockingIOError: continue
                if not chunk: sel.unregister(k.fileobj); continue
                data.extend(chunk[:cap-len(data)])
                if len(data)==cap: result='HELD_OUTPUT'; break
            if result=='HELD_OUTPUT': break
    except (OSError,ValueError) as e:
        errors.append(['read',type(e).__name__]); result='HELD_IO'
    finally:
        try:
            if p.returncode is None:
                # Do not reap the leader before the group operations. A retained child PID cannot be reused.
                try:
                    if wrong_identity or os.getpgid(p.pid)!=p.pid: raise PermissionError('group identity held')
                    for sig in (signal.SIGTERM,signal.SIGKILL):
                        if deny and sig==signal.SIGKILL: raise PermissionError('injected group denial')
                        try: os.killpg(p.pid,sig); events.append([sig.name,'sent'])
                        except ProcessLookupError: events.append([sig.name,'absent'])
                        if sig==signal.SIGTERM: time.sleep(.05)
                    clean_group=True
                except OSError as e:
                    errors.append(['group',type(e).__name__]); result='HELD_CONTAINMENT'
                    # Direct owned child fallback only; never claim group cleanup from this.
                    try: p.kill(); events.append(['direct','attempted'])
                    except OSError as exc: errors.append(['direct',type(exc).__name__])
        finally:
            try:
                try: p.wait(timeout=3); reaped=True
                except (OSError,subprocess.TimeoutExpired) as e: errors.append(['wait',type(e).__name__]); result='HELD_CLEANUP'
            finally:
                try:
                    if sel is not None: sel.close()
                finally:
                    p.stdout.close(); closed=p.stdout.closed
    if errors and result=='VERIFIED': result='HELD_CLEANUP'
    return dict(mode=mode,decision=result,signals=events,errors=errors,reaped=reaped,pipe_closed=closed,group_signals_completed=clean_group,retained=len(data),ready=b'ready\n' in data,exit=p.returncode,ns=int((time.monotonic()-start)*1e9))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*_): pass
    def do_GET(self):
        if self.path=='/redirect': self.send_response(302); self.send_header('Location','https://example.invalid/'); self.send_header('Content-Length','0'); self.end_headers(); return
        if self.path=='/cached': self.send_response(304); self.send_header('ETag','"v1"'); self.end_headers(); return
        body=b'x'* (8192 if self.path=='/large' else 64)
        self.send_response(200); self.send_header('Content-Length',str(len(body)+(1 if self.path=='/truncated' else 0))); self.send_header('ETag','"v1"'); self.end_headers(); self.wfile.write(body)
        if self.path=='/truncated': self.close_connection=True


def read_bounded(c,path,cap=128,cache=None):
    try:
        c.request('GET',path); r=c.getresponse(); status=r.status
        if status==304: return ('VERIFIED_CACHE',0) if cache==('"v1"',path) and r.getheader('ETag')=='"v1"' else ('HELD_CACHE',0)
        if status!=200: return 'HELD_STATUS',0
        n=r.getheader('Content-Length')
        if n is None or not n.isdecimal() or int(n)>cap: return 'HELD_SIZE',0
        body=r.read(cap+1)
        if len(body)!=int(n) or len(body)>cap: return 'HELD_BODY',len(body)
        return ('VERIFIED',len(body)) if body==b'x'*64 else ('HELD_BODY',len(body))
    except (OSError,http.client.HTTPException): return 'HELD_IO',0
    finally: c.close()


def root(rows):
    h=hashlib.sha256(b'ITR-R1-prefix').digest()
    for row in rows: h=hashlib.sha256(b'\x01'+h+hashlib.sha256(parent.wire(row)).digest()).digest()
    return len(rows),h.hex()


def witness_check(pin,history,available=True):
    if not available or pin is None: return 'HELD_UNAVAILABLE'
    if type(pin[0]) is not int or not 0<=pin[0]<=len(history): return 'HELD_ROLLBACK'
    if root(history[:pin[0]])!=pin: return 'HELD_CONFLICT'
    return 'CURRENT' if len(history)==pin[0] else 'VERIFIED_EXTENSION'


class Tests(unittest.TestCase):
    def test_execution_reconciliation(self):
        with tempfile.TemporaryDirectory() as d:
            marker=pathlib.Path(d)/'late'; rows=[]
            for mode,deny,wrong in [('ok',False,False),('bad',False,False),('flood',False,False),('tree',False,False),('closed',False,False),('blocked',True,False),('blocked',False,True)]:
                rows.append(supervise(mode,marker,deny,wrong)); print('WORKER',json.dumps(rows[-1]),flush=True)
            time.sleep(3.5); absent=not marker.exists(); print('DESCENDANT_MARKER',json.dumps({'absent':absent}),flush=True)
            self.assertTrue(all(r['reaped'] and r['pipe_closed'] and r['retained']<=4096 for r in rows)); self.assertEqual([r['decision'] for r in rows[:3]],['VERIFIED','HELD_RESULT','HELD_OUTPUT']); self.assertTrue(all(r['decision']=='HELD_TIMEOUT' and r['group_signals_completed'] for r in rows[3:5])); self.assertTrue(rows[3]['ready']); self.assertTrue(absent); self.assertEqual([r['decision'] for r in rows[5:]],['HELD_CONTAINMENT']*2); self.assertTrue(all(not r['group_signals_completed'] for r in rows[5:]))
    def test_transport_reconciliation(self):
        exe=shutil.which('openssl')
        if not exe: self.skipTest('existing openssl unavailable')
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); conf=p/'conf'; conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n')
            subprocess.run([exe,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(p/'key'),'-out',str(p/'cert')],check=True,capture_output=True,timeout=20)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'cert',p/'key'); client=ssl.create_default_context(cafile=str(p/'cert')); srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler); srv.daemon_threads=True; srv.socket=ctx.wrap_socket(srv.socket,server_side=True); t=threading.Thread(target=srv.serve_forever,daemon=True); t.start(); rows=[]
            try:
                for path,cache,want in [('/ok',None,'VERIFIED'),('/large',None,'HELD_SIZE'),('/redirect',None,'HELD_STATUS'),('/truncated',None,'HELD_BODY'),('/cached',None,'HELD_CACHE'),('/cached',('"v1"','/wrong'),'HELD_CACHE'),('/cached',('"v1"','/cached'),'VERIFIED_CACHE')]:
                    c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=client,timeout=3); got,n=read_bounded(c,path,cache=cache); rows.append([path,cache,got,n]); self.assertEqual(got,want)
            finally: srv.shutdown(); srv.server_close(); t.join(5)
            print('NATIVE_READS',json.dumps(rows))
    def test_witness_reconciliation(self):
        h=[['epoch','e1'],['nonce','a'],['nonce','b']]; pin=root(h[:2]); latest=root(h)
        cases=[(pin,h,True,'VERIFIED_EXTENSION'),(latest,h,True,'CURRENT'),(latest,h[:2],True,'HELD_ROLLBACK'),(pin,[h[1],h[0],h[2]],True,'HELD_CONFLICT'),(pin,[h[0],['nonce','c'],h[2]],True,'HELD_CONFLICT'),(pin,h,False,'HELD_UNAVAILABLE'),(None,h,True,'HELD_UNAVAILABLE'),(root(h[:1]),h[:1],True,'CURRENT')]
        for p,rows,available,want in cases: self.assertEqual(witness_check(p,rows,available),want)
        print('WITNESS_CONTROLS',json.dumps({'cases':[c[3] for c in cases],'joint_rollback_negative_control':True,'proof':'full-prefix-recomputation'}))
    def test_epoch_reconciliation(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'e.db'; db=parent.connect(path); pin=parent.append(db,(0,'genesis'),'epoch','e1'); db.close(); barrier=threading.Barrier(8)
            def contender(i):
                db=parent.connect(path)
                try: barrier.wait(timeout=5); return i,parent.append(db,pin,'epoch','e'+str(i+2))
                finally: db.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(contender,range(8)))
            winners=[(i,p) for i,p in results if p is not None]; self.assertEqual(len(winners),1); i,current=winners[0]; epoch='e'+str(i+2); db=parent.connect(path); self.assertEqual(parent.reconcile(db,pin,('epoch',epoch)),'ADVANCE_PIN'); self.assertEqual(parent.reconcile(db,pin,('epoch','conflict')),'HELD_CONFLICT'); self.assertIsNone(parent.append(db,current,'nonce',json.dumps(['e1','n']))); self.assertIsNone(parent.append(db,current,'epoch','e1')); final=parent.append(db,current,'nonce',json.dumps([epoch,'n'])); self.assertIsNotNone(final); self.assertIsNone(parent.append(db,final,'nonce',json.dumps([epoch,'n']))); self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); db.close()
            print('EPOCH_RACE',json.dumps({'contenders':8,'committed':1,'stale_pin_rejected':7,'conflict_held':1,'stale_epoch_rejected':2,'current_nonce_admitted':1,'replay_rejected':1}))


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--worker':
        mode,marker=sys.argv[2:]
        if mode in ('tree','closed'):
            subprocess.Popen([sys.executable,'-B',__file__,'--worker','descendant',marker],stdout=subprocess.DEVNULL if mode=='closed' else None,stderr=subprocess.DEVNULL if mode=='closed' else None)
            if mode=='closed': os.close(1); os.close(2)
            time.sleep(6)
        elif mode=='descendant':
            signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',flush=True); time.sleep(3); pathlib.Path(marker).write_text('escaped')
        elif mode=='blocked': time.sleep(6)
        elif mode=='flood':
            while True: os.write(1,b'x'*1024)
        else: print('OK' if mode=='ok' else 'BAD')
        sys.exit(0)
    unittest.main(verbosity=2)
