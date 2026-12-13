"""Isolated lab: no production imports, external network or credential access."""
import datetime, email.utils, hashlib, hmac, http.client, http.server, json, math, os, pathlib, re, shutil, sqlite3, ssl, subprocess, tempfile, threading, time, unittest


def date(value):
    if not isinstance(value,str): raise ValueError('date')
    d=email.utils.parsedate_to_datetime(value)
    if d.tzinfo is None or email.utils.format_datetime(d.astimezone(datetime.timezone.utc),usegmt=True)!=value: raise ValueError('date')
    return int(d.timestamp())


def plan(method,status,headers,wall,elapsed,budget,attempt,authorized):
    if authorized is not True: return 'HELD_AUTH',0
    if method not in ('GET','HEAD'): return 'RECONCILE_ONLY',0
    if any(type(x) is not int or x<0 for x in (wall,elapsed,budget,attempt)): return 'HELD_INPUT',0
    if status not in (None,429,500,502,503,504) and not (status==403 and ('retry-after' in headers or headers.get('remaining')=='0')): return 'HELD_STATUS',0
    if attempt>=3 or elapsed>=budget: return 'HELD_BUDGET',0
    delay=60*2**attempt if status in (403,429) else 2**attempt
    try:
        server=date(headers['date']) if 'date' in headers else wall
        if abs(server-wall)>30: return 'HELD_SKEW',0
        if 'retry-after' in headers:
            v=headers['retry-after']
            delay=max(1,int(v)) if isinstance(v,str) and re.fullmatch('[0-9]{1,9}',v) else max(1,date(v)-min(server,wall))
        if headers.get('remaining')=='0':
            v=headers['reset']
            if not isinstance(v,str) or not re.fullmatch('[0-9]{1,12}',v): raise ValueError('reset')
            delay=max(delay,int(v)-min(server,wall)+1)
    except (KeyError,ValueError,TypeError,OverflowError): return 'HELD_HEADER',0
    return ('ELIGIBLE_READ',delay) if delay<=300 and elapsed+delay<budget else ('HELD_BUDGET',0)


def sha(data): return hashlib.sha256(data).hexdigest()
def tag(key,domain,fields): return hmac.new(key,json.dumps([domain,fields],separators=(',',':')).encode(),hashlib.sha256).hexdigest()
def seal(key,scope,etag,body,created):
    if not isinstance(scope,tuple) or len(scope)!=5 or not all(isinstance(x,str) and x for x in scope) or not re.fullmatch(r'"[\x21\x23-\x7e]+"',etag) or type(created) is not int or type(body) is not bytes: raise ValueError('cache')
    fields=[list(scope),etag,sha(body),created]
    return fields,tag(key,'cache-v1',fields),body


def admit(key,record,scope,etag,now,authorize):
    fields,mac,body=record
    return (authorize(scope) is True and type(now) is int and fields[0]==list(scope) and fields[1]==etag and 0<=now-fields[3]<=30 and sha(body)==fields[2] and hmac.compare_digest(mac,tag(key,'cache-v1',fields)))


def transition(db,key,old,new,inject):
    if (old,new) not in (('QUEUED','UNCERTAIN'),('UNCERTAIN','VERIFIED')): raise ValueError('transition')
    db.execute('BEGIN IMMEDIATE')
    try:
        row=db.execute('SELECT state,mac FROM ledger WHERE id=1').fetchone()
        if row!=(old,tag(key,'state-v1',[1,old])): raise ValueError('state evidence')
        inject('before_update')
        db.execute('UPDATE ledger SET state=?,mac=? WHERE id=1',(new,tag(key,'state-v1',[1,new])))
        inject('after_update'); db.commit()
    except BaseException: db.rollback(); raise


class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True
    accepted=0
    def get_request(self):
        s,a=super().get_request(); self.accepted+=1; return s,a


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*_): pass
    def do_GET(self):
        if self.path!='/fixture': self.send_error(404); return
        body=b'x'*1024; etag='"fixture-v1"'; unchanged=self.headers.get('If-None-Match')==etag
        self.send_response(304 if unchanged else 200); self.send_header('ETag',etag)
        if not unchanged: self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        if not unchanged: self.wfile.write(body)


class Tests(unittest.TestCase):
    def test_temporal(self):
        wall=1700000000; fmt=lambda n:email.utils.formatdate(n,usegmt=True)
        cases=[({},0,100,0,('ELIGIBLE_READ',60)),({'retry-after':'5'},0,100,0,('ELIGIBLE_READ',5)),({'retry-after':fmt(wall+20),'date':fmt(wall)},0,100,0,('ELIGIBLE_READ',20)),({'retry-after':'5','remaining':'0','reset':str(wall+19)},0,100,0,('ELIGIBLE_READ',20)),({'date':fmt(wall+31)},0,100,0,('HELD_SKEW',0)),({'retry-after':'bad'},0,100,0,('HELD_HEADER',0)),({'remaining':'0'},0,100,0,('HELD_HEADER',0)),({'retry-after':'5'},95,100,0,('HELD_BUDGET',0)),({},0,100,3,('HELD_BUDGET',0)),({'retry-after':'301'},0,500,0,('HELD_BUDGET',0))]
        for h,e,b,a,want in cases: self.assertEqual(plan('GET',429,h,wall,e,b,a,True),want)
        for method in ('POST','PUT','DELETE','PATCH'):
            for status in (None,200,429,503): self.assertEqual(plan(method,status,{},wall,0,100,0,True),('RECONCILE_ONLY',0))
        self.assertEqual(plan('GET',429,{},wall,0,100,0,False),('HELD_AUTH',0))
        print('TEMPORAL',json.dumps({'cases':27,'write_replays':0}))
    def test_cache(self):
        key=b'fixture-key'*4; scope=('actor','epoch1','owner/repo','receipt/1','json'); r=seal(key,scope,'"x"',b'abc',100)
        self.assertTrue(admit(key,r,scope,'"x"',110,lambda _:True)); rejected=0
        for i in range(5):
            altered=list(scope); altered[i]+='other'; self.assertFalse(admit(key,r,tuple(altered),'"x"',110,lambda _:True)); rejected+=1
        for record,etag,now,auth in [(r,'"y"',110,True),(r,'"x"',131,True),(r,'"x"',99,True),(r,'"x"',110,False),((r[0],r[1],b'bad'),'"x"',110,True),((r[0],'0'*64,r[2]),'"x"',110,True)]:
            self.assertFalse(admit(key,record,scope,etag,now,lambda _:auth)); rejected+=1
        print('CACHE',json.dumps({'accepted':1,'rejected':rejected}))
    def test_transaction_faults(self):
        key=b'fixture-key'*4; rows=[]
        for mode in ('DELETE','WAL'):
            for old,new in (('QUEUED','UNCERTAIN'),('UNCERTAIN','VERIFIED')):
                for point in ('before_update','after_update'):
                    with tempfile.TemporaryDirectory() as d:
                        p=pathlib.Path(d)/'db'; db=sqlite3.connect(p,isolation_level=None); self.assertEqual(db.execute('PRAGMA journal_mode='+mode).fetchone()[0].upper(),mode); db.execute('PRAGMA synchronous=FULL'); db.execute('CREATE TABLE ledger(id INTEGER PRIMARY KEY,state TEXT,mac TEXT)'); db.execute('INSERT INTO ledger VALUES(1,?,?)',(old,tag(key,'state-v1',[1,old])))
                        def fault(stage):
                            if stage==point: raise OSError('injected application fault')
                        with self.assertRaises(OSError): transition(db,key,old,new,fault)
                        db.close(); db=sqlite3.connect(p,isolation_level=None); self.assertEqual(db.execute('SELECT state FROM ledger').fetchone()[0],old); self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); transition(db,key,old,new,lambda _:None); self.assertEqual(db.execute('SELECT state FROM ledger').fetchone()[0],new)
                        db.execute("UPDATE ledger SET state='UNCERTAIN',mac='bad'")
                        with self.assertRaises(ValueError): transition(db,key,'UNCERTAIN','VERIFIED',lambda _:None)
                        db.close(); rows.append([mode,old,new,point])
        print('TRANSACTIONS',json.dumps({'rollback_recovery':len(rows),'corruption_rejected':len(rows),'cases':rows}))
    def test_tls_connections(self):
        openssl=shutil.which('openssl')
        if not openssl: self.skipTest('existing openssl unavailable; TLS unqualified')
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); conf=p/'config'; conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
            subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(p/'key'),'-out',str(p/'cert')],check=True,capture_output=True,timeout=20)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'cert',p/'key'); client=ssl.create_default_context(cafile=str(p/'cert'))
            srv=Server(('127.0.0.1',0),Handler); srv.socket=ctx.wrap_socket(srv.socket,server_side=True); thread=threading.Thread(target=srv.serve_forever,daemon=True); thread.start(); results={}
            try:
                for mode in ('fresh','reuse','conditional'):
                    initial=srv.accepted; total=notmod=0; times=[]; c=None
                    try:
                        for i in range(12):
                            if c is None: c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=client,timeout=5)
                            start=time.monotonic_ns(); c.request('GET','/fixture',headers={'If-None-Match':'"fixture-v1"'} if mode=='conditional' and i else {}); response=c.getresponse(); body=response.read(); times.append(time.monotonic_ns()-start); total+=len(body); notmod+=response.status==304
                            self.assertEqual((response.status,body),(304,b'') if mode=='conditional' and i else (200,b'x'*1024))
                            if mode=='fresh': c.close(); c=None
                    finally:
                        if c: c.close()
                    results[mode]={'requests':12,'tls_connections':srv.accepted-initial,'body_bytes':total,'not_modified':notmod,'ns':times}
            finally: srv.shutdown(); srv.server_close(); thread.join(5)
            self.assertEqual([results[m]['tls_connections'] for m in ('fresh','reuse','conditional')],[12,1,1]); self.assertEqual(results['conditional']['body_bytes'],1024); print('TLS_LOOPBACK',json.dumps(results))

if __name__=='__main__': unittest.main(verbosity=2)
