"""Isolated controlled experiments. Only loopback TLS, synthetic evidence and temp files."""
import hashlib,hmac,http.client,http.server,json,os,pathlib,random,shutil,socket,ssl,statistics,subprocess,tempfile,threading,time,unittest


def dispatch(clock,wait,auth,method,delay,budget,call,cancel):
    if method not in ('GET','HEAD'): return 'HELD_WRITE'
    start=clock(); deadline=start+budget
    if cancel() or not auth(): return 'HELD_AUTH_CANCEL'
    if delay<0 or budget<=delay: return 'HELD_BUDGET'
    wait(delay)
    if cancel() or not auth(): return 'HELD_AUTH_CANCEL'
    remaining=deadline-clock()
    if remaining<=0 or remaining>budget: return 'HELD_BUDGET'
    result=call(remaining)
    if clock()>=deadline: return 'HELD_LATE'
    if cancel() or not auth(): return 'HELD_AUTH_CANCEL'
    return 'VERIFIED' if result is True else 'HELD_RESULT'


def mac(key,fields): return hmac.new(key,json.dumps(fields,separators=(',',':')).encode(),hashlib.sha256).hexdigest()
def record(key,seq,prev,state):
    f=[seq,prev,state]; return [f,mac(key,f)]
def validate(key,rows,anchor):
    if not isinstance(rows,list) or not rows: return False
    prev='genesis'; state=None
    for i,r in enumerate(rows,1):
        if not isinstance(r,list) or len(r)!=2 or not isinstance(r[0],list) or len(r[0])!=3 or not isinstance(r[1],str): return False
        f,t=r
        if type(f[0]) is not int or f[0]!=i or f[1]!=prev or (state,f[2]) not in ((None,'QUEUED'),('QUEUED','UNCERTAIN'),('UNCERTAIN','VERIFIED')) or not hmac.compare_digest(t,mac(key,f)): return False
        state=f[2]; prev=t
    return anchor==(len(rows),prev)


def proof(key,scope,nonce,seq,digest):
    f=[scope,nonce,seq,digest]; return [f,mac(key,f)]
def admit(key,p,scope,nonce,seq,digest,used,authorized):
    if not authorized or nonce in used or type(seq) is not int: return False
    expected=proof(key,scope,nonce,seq,digest)
    if not isinstance(p,list) or len(p)!=2 or p[0]!=expected[0] or not isinstance(p[1],str) or not hmac.compare_digest(p[1],expected[1]): return False
    used.add(nonce); return True


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args): pass
    def do_GET(self):
        _,nd,combined,size=self.path.split('/'); size=int(size)
        self.connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,int(nd))
        body=b'x'*size
        header=('HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n'%size).encode()
        if combined=='1': self.connection.sendall(header+body)
        else:
            self.connection.sendall(header)
            if body: self.connection.sendall(body)


class Tests(unittest.TestCase):
    def test_temporal_dispatch(self):
        cases=[('normal','VERIFIED'),('revoked','HELD_AUTH_CANCEL'),('cancelled','HELD_AUTH_CANCEL'),('oversleep','HELD_BUDGET'),('backward','HELD_BUDGET'),('late','HELD_LATE'),('bad_result','HELD_RESULT'),('post','HELD_WRITE'),('pre_denied','HELD_AUTH_CANCEL'),('budget','HELD_BUDGET'),('post_revoked','HELD_AUTH_CANCEL')]; out=[]
        for mode,want in cases:
            now=[0]; calls=[]
            def wait(n): now[0]+= {'oversleep':20,'backward':-5}.get(mode,n)
            def auth(): return mode!='pre_denied' and not(mode=='revoked' and now[0]>=2) and not(mode=='post_revoked' and calls)
            def call(n): calls.append(n); now[0]+=10 if mode=='late' else 1; return mode!='bad_result'
            got=dispatch(lambda:now[0],wait,auth,'POST' if mode=='post' else 'GET',10 if mode=='budget' else 2,10,call,lambda:mode=='cancelled' and now[0]>=2)
            self.assertEqual(got,want); self.assertEqual(len(calls),int(mode in ('normal','late','bad_result','post_revoked'))); out.append([mode,got,calls])
        print('TEMPORAL_CAUSAL',json.dumps(out))
    def test_persistence_anchor(self):
        key=b'fixture-key'; rows=[]; prev='genesis'
        for i,state in enumerate(('QUEUED','UNCERTAIN','VERIFIED'),1): rows.append(record(key,i,prev,state)); prev=rows[-1][1]
        anchor=(3,prev); data=json.dumps(rows,separators=(',',':')).encode(); mutants=[data[:-1],data[:len(data)//2],data+b'x',json.dumps(rows[:2]).encode(),json.dumps([rows[0],rows[2]]).encode(),json.dumps(rows[::-1]).encode(),json.dumps(rows+[rows[-1]]).encode(),json.dumps([rows[0],record(key,2,rows[0][1],'VERIFIED'),rows[2]]).encode()]
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'checkpoint'; p.write_bytes(data); self.assertTrue(validate(key,json.loads(p.read_bytes()),anchor))
            for m in mutants:
                p.write_bytes(m)
                try: accepted=validate(key,json.loads(p.read_bytes()),anchor)
                except (ValueError,UnicodeError): accepted=False
                self.assertFalse(accepted)
        self.assertTrue(validate(key,rows[:2],(2,rows[1][1]))) # stale-anchor negative control
        print('PERSISTENCE_CAUSAL',json.dumps({'valid':1,'mutations_rejected':len(mutants),'stale_anchor_accepts_old_state':True}))
    def test_nonce_contract(self):
        key=b'fixture-key'; scope=['actor','epoch1','repo','issue1']; nonce='fixture-nonce'; digest=hashlib.sha256(b'x').hexdigest(); p=proof(key,scope,nonce,3,digest); used=set()
        self.assertTrue(admit(key,p,scope,nonce,3,digest,used,True)); self.assertFalse(admit(key,p,scope,nonce,3,digest,used,True))
        for s,n,q,d,a in [(scope,'other',3,digest,True),(['actor','epoch2','repo','issue1'],nonce,3,digest,True),(scope,nonce,4,digest,True),(scope,nonce,3,'0'*64,True),(scope,nonce,3,digest,False)]: self.assertFalse(admit(key,p,s,n,q,d,set(),a))
        self.assertFalse(admit(key,[p[0],'0'*64],scope,nonce,3,digest,set(),True)); self.assertTrue(admit(key,p,scope,nonce,3,digest,set(),True)) # lost replay state
        print('NONCE_CAUSAL',json.dumps({'positive':1,'rejected':7,'lost_nonce_state_accepts_replay':True}))
    def test_tls_factorial(self):
        openssl=shutil.which('openssl')
        if not openssl: self.skipTest('existing openssl unavailable')
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); conf=p/'config'; conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n')
            subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(p/'key'),'-out',str(p/'cert')],check=True,capture_output=True,timeout=20)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'cert',p/'key'); client=ssl.create_default_context(cafile=str(p/'cert'))
            server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler); server.daemon_threads=True; server.socket=ctx.wrap_socket(server.socket,server_side=True); thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start(); results=[]
            cells=[(nd,combined,size) for nd in (0,1) for combined in (0,1) for size in (0,1024,16384)]; rng=random.Random(4721183)
            try:
                for block in range(3):
                    rng.shuffle(cells)
                    for nd,combined,size in cells:
                        c=http.client.HTTPSConnection('127.0.0.1',server.server_port,context=client,timeout=5)
                        try:
                            t=time.monotonic_ns(); c.connect(); handshake=time.monotonic_ns()-t; sock=c.sock; times=[]
                            for i in range(4):
                                t=time.monotonic_ns(); c.request('GET',f'/{nd}/{combined}/{size}'); r=c.getresponse(); body=r.read(); times.append(time.monotonic_ns()-t); self.assertEqual((r.status,body),(200,b'x'*size)); self.assertIs(c.sock,sock)
                            results.append({'block':block,'nodelay':nd,'combined':combined,'size':size,'connect_ns':handshake,'request_ns':times})
                        finally: c.close()
            finally: server.shutdown(); server.server_close(); thread.join(5)
            self.assertEqual(len(results),36); print('TLS_CAUSAL',json.dumps(results,separators=(',',':')))

if __name__=='__main__': unittest.main(verbosity=2)
