#!/usr/bin/env python3
"""Fresh acceptance cohorts, on the exact specialist full archive; no WAN or soak."""
import argparse, base64, collections, contextlib, hashlib, io, itertools, json, os, pathlib, platform, random, sqlite3, ssl, subprocess, sys, tempfile, time, zipfile, zlib
PIN='1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301'
REPO='fixture/private'; ISSUE=1
STAGES=('before-intent-commit','after-intent-commit','after-effect','after-id-commit','after-readback','after-ack-commit')
CRASH=81
sha=lambda b:hashlib.sha256(b).hexdigest()
wire=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'))
identity=lambda repo,issue,h:sha(json.dumps([repo.lower(),issue,h]).encode())
def check(ok,label):
    if not ok: raise AssertionError(label)
def emit(label,obj): print(label,wire(obj),flush=True)
def db(path):
    d=sqlite3.connect(path,timeout=3); check(d.execute('PRAGMA journal_mode=WAL').fetchone()==('wal',),'WAL'); d.execute('PRAGMA synchronous=FULL'); return d
def rows(path,sql,args=()):
    with contextlib.closing(db(path)) as d:return d.execute(sql,args).fetchall()
def integrity(path): return rows(path,'PRAGMA integrity_check')==[('ok',)]
def part(data,ident):
    return 'ITR/2 PART\n'+wire(dict(index=1,previous=None,sha256=sha(data),base64=base64.b64encode(data).decode(),transfer=ident))
def kill(): os._exit(CRASH)
class Receiver:
    """Durable local effect/attempt surrogate; explicitly not HTTP/TLS or remote GitHub."""
    def __init__(self,root,stage=None,index=None):
        self.path=root/'receiver.db'; self.stage=stage; self.index=index
        with contextlib.closing(db(self.path)) as d,d:
            d.execute('CREATE TABLE IF NOT EXISTS effects(cid INTEGER PRIMARY KEY,repo TEXT,issue INTEGER,body TEXT)')
            d.execute('CREATE TABLE IF NOT EXISTS attempts(cid INTEGER)')
    def verify_repo(self,repo): check(repo==REPO,'repo')
    def post(self,repo,issue,body):
        check((repo,issue)==(REPO,ISSUE),'route')
        with contextlib.closing(db(self.path)) as d,d:
            cid=d.execute('SELECT coalesce(max(cid),0)+1 FROM effects').fetchone()[0]
            d.execute('INSERT INTO attempts VALUES(?)',(cid,));d.execute('INSERT INTO effects VALUES(?,?,?,?)',(cid,repo,issue,body))
        if self.stage=='after-effect' and cid==self.index+1:kill()
        return cid
    def comment(self,repo,issue,cid):
        q=rows(self.path,'SELECT body FROM effects WHERE cid=? AND repo=? AND issue=?',(cid,repo,issue));check(len(q)==1,'effect missing')
        if self.stage=='after-readback' and cid==self.index+1:kill()
        return q[0][0]
    def census(self):return rows(self.path,'SELECT cid,body FROM effects ORDER BY cid'),len(rows(self.path,'SELECT cid FROM attempts'))
def journal(path):
    with contextlib.closing(db(path)) as d,d:d.execute('CREATE TABLE IF NOT EXISTS records(ident TEXT,idx INTEGER,body TEXT,cid INTEGER,acked INTEGER,PRIMARY KEY(ident,idx))')
def instrument(runtime,root,stage,index):
    original=runtime.connect_db
    class Connection(sqlite3.Connection):
        pending=None
        def execute(self,sql,parameters=()):
            result=super().execute(sql,parameters)
            if sql.startswith('INSERT INTO records') and parameters[1]==index:self.pending='intent'
            elif sql.startswith('UPDATE records SET cid=?,acked=1') and parameters[2]==index:self.pending='ack'
            elif sql.startswith('UPDATE records SET cid=? WHERE') and parameters[2]==index:self.pending='id'
            return result
        def __exit__(self,t,v,tb):
            pending=self.pending;self.pending=None
            if t is None and pending=='intent' and stage=='before-intent-commit':kill()
            r=super().__exit__(t,v,tb)
            if t is None and stage=={'intent':'after-intent-commit','id':'after-id-commit','ack':'after-ack-commit'}.get(pending):kill()
            return r
    def connect(path):
        if pathlib.Path(path)!=root/'native.db':return original(path)
        d=sqlite3.connect(path,timeout=3,factory=Connection);check(d.execute('PRAGMA journal_mode=WAL').fetchone()==('wal',),'journal WAL');d.execute('PRAGMA synchronous=FULL');return d
    runtime.connect_db=connect

def fresh_root(parent,n):
    root=parent/str(n);root.mkdir(mode=0o700);return root

def attempt(runtime,lease,p,h,client,known=None):
    try:return runtime.native_send(lease,p,h,client,known=known)[0]
    except (runtime.Held,ValueError,sqlite3.Error,OSError):return 'HELD'

def independent_receipt(effects,data):
    check(len(effects)==2,'two effects'); (i,p),(j,r)=effects
    check(p.startswith('ITR/2 PART\n') and r.startswith('ITR/2 RECEIPT\n'),'headers')
    a=json.loads(p.split('\n',1)[1]);b=json.loads(r.split('\n',1)[1]);raw=base64.b64decode(a['base64'],validate=True)
    if a.get('codec')=='zlib':raw=zlib.decompress(raw)
    h=sha(data);ident=identity(REPO,ISSUE,h)
    check(raw==data and a['sha256']==h and a['transfer']==ident and a['index']==1 and a['previous'] is None,'part bytes/context')
    check(b==dict(bytes=len(data),parts=1,sha256=h,transfer=ident,last=i),'receipt fields');check(i!=j,'distinct IDs')

def decisions(runtime,root,detail):
    counts=collections.Counter(); posts=0; checks=0
    cases=itertools.product((False,True),('fresh','expired','backward'),(False,True),('absent','unknown','known','conflict'),range(5))
    for n,(active,age,review,prior,rep) in enumerate(cases):
        r=fresh_root(root,n);l=runtime.open_lease(r,REPO,ISSUE,owner=os.getpid());p=r/'input';data=f'fixture-{n:03d}-{rep}'.encode();p.write_bytes(data);h=sha(data);ident=identity(REPO,ISSUE,h);client=Receiver(r)
        with contextlib.closing(db(l/'lease.db')) as d,d:
            d.execute('UPDATE lease SET active=?',(int(active),))
            if age=='expired':d.execute('UPDATE lease SET wall=wall-10000,mono=mono-10000')
            if age=='backward':d.execute('UPDATE lease SET mono=mono+10000')
        if prior!='absent':
            journal(r/'native.db');body=part(data,ident);cid=None
            if prior=='known':
                with contextlib.closing(db(client.path)) as d,d:d.execute('INSERT INTO effects VALUES(?,?,?,?)',(1,REPO,ISSUE,body))
                cid=1
            if prior=='conflict':body+='wrong'
            with contextlib.closing(db(r/'native.db')) as d,d:d.execute('INSERT INTO records VALUES(?,?,?,?,0)',(ident,0,body,cid))
        # Oracle is driven entirely by predeclared inputs, not runtime return values.
        expected=('DENY',0) if not active or age!='fresh' else (('HELD',0) if not review or prior in ('unknown','conflict') else ('ACKED',2 if prior=='absent' else 1))
        got=attempt(runtime,l,p,h if review else '0'*64,client);effects,k=client.census();counts[got]+=1;posts+=k
        row=dict(n=n,active=active,age=age,review=review,prior=prior,rep=rep,expected=expected,actual=[got,k],effects=len(effects));detail.write(wire(row)+'\n');detail.flush()
        check((got,k)==expected,row)
        if got=='ACKED':independent_receipt(effects,data)
        for path in (l/'lease.db',client.path,r/'native.db'):
            if path.exists():check(integrity(path),'integrity');checks+=1
        runtime.lease_status(l,True)
    check(sum(counts.values())==240,'decision census');emit('DECISIONS',dict(cases=240,counts=counts,posts=posts,integrity=checks,unauthorized_posts=0,oracle_scope='synthetic lease/review/known-state only'))

def crash_worker(runtime,args):
    root=pathlib.Path(args.worker_root);lease=pathlib.Path(args.lease);p=root/'input';client=Receiver(root,args.stage,args.index)
    instrument(runtime,root,args.stage,args.index)
    runtime.native_send(lease,p,sha(p.read_bytes()),client);raise AssertionError('injection not reached')

def crashes(runtime,root,detail,package):
    counts=collections.Counter();post_total=0;integrity_total=0;known_count=0;before_reopen_total=0
    for n,(index,stage,rep) in enumerate(itertools.product((0,1),STAGES,range(10))):
        r=fresh_root(root,n);lease=runtime.open_lease(r,REPO,ISSUE,owner=os.getpid());p=r/'input';data=f'crash-{n:03d}-{rep}'.encode();p.write_bytes(data);h=sha(data);client=Receiver(r)
        run=subprocess.run([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),str(package),'--worker-root',str(r),'--lease',str(lease),'--stage',stage,'--index',str(index)],capture_output=True,text=True,timeout=20)
        check(run.returncode==CRASH,dict(n=n,exit=run.returncode,stderr=run.stderr,stdout=run.stdout))
        before,k0=client.census(); before_reopen_total+=k0
        check(k0==index+(stage in ('after-effect','after-id-commit','after-readback','after-ack-commit')),'initial effect count')
        rec=rows(r/'native.db','SELECT idx,cid,acked FROM records ORDER BY idx');expected_rec=[(0,1,1)] if index==1 else []
        if stage!='before-intent-commit':expected_rec.append((index,index+1 if stage in ('after-id-commit','after-readback','after-ack-commit') else None, int(stage=='after-ack-commit')))
        check(rec==expected_rec,dict(n=n,rec=rec,expected=expected_rec));check(integrity(r/'native.db') and integrity(client.path),'pre-reopen integrity');integrity_total+=2
        # Fresh scope in the same durable parent. Blind reopen must hold unknown IDs without posting.
        runtime.lease_status(lease,True);new=runtime.open_lease(r,REPO,ISSUE,owner=os.getpid());got=attempt(runtime,new,p,h,client)
        effects,k1=client.census();unknown=stage in ('after-intent-commit','after-effect')
        check(got==('HELD' if unknown else 'ACKED'),'reopen result');check(k1==(k0 if unknown else 2),'reopen post count')
        if stage=='after-effect':
            result=attempt(runtime,new,p,h,client,known=(index,index+1));_,k2=client.census();check(k2==k1,'known-ID reconciliation must not post');check(result==('HELD' if index==0 else 'ACKED'),'known-ID outcome');known_count+=1
            check(attempt(runtime,new,p,h,client)=='ACKED','explicit resume')
        effects,k=client.census();expected_final='HELD' if stage=='after-intent-commit' else 'ACKED'
        check(k==(index if expected_final=='HELD' else 2),'final post count');check(len(effects)==k,'effects/attempts');check(len(set(b for _,b in effects))==len(effects),'duplicate bodies')
        if expected_final=='ACKED':
            independent_receipt(effects,data);check(rows(r/'native.db','SELECT idx,cid,acked FROM records ORDER BY idx')==[(0,1,1),(1,2,1)],'final journal')
        else:check(rows(r/'native.db','SELECT idx,cid,acked FROM records ORDER BY idx')==expected_rec,'held intent retained')
        check(integrity(r/'native.db') and integrity(client.path),'after reopen integrity');integrity_total+=2;runtime.lease_status(new,True)
        row=dict(n=n,index=index,stage=stage,rep=rep,child_exit=run.returncode,child_stdout=run.stdout,child_stderr=run.stderr,initial_records=rec,initial_posts=k0,reopen=got,reopen_posts=k1,final=expected_final,final_posts=k,final_effects=len(effects));detail.write(wire(row)+'\n');detail.flush();counts[expected_final]+=1;post_total+=k
    check(sum(counts.values())==120,'crash census');emit('CRASHES',dict(cases=120,stages=6,frames=2,counts=counts,post_initial=before_reopen_total,post_final=post_total,known_read_only=known_count,integrity=integrity_total,duplicates=0,automatic_retries=0,scope='real process exit; durable receiver surrogate; no actual HTTP or power failure'))

def corpus(transport,detail):
    rng=random.Random(1262026);frozen=hashlib.sha256();totals=collections.Counter();chosen=raw_total=0
    sizes=(1,15,64,255,512,1024,2048,4096,8191,8192)
    for n in range(1000):
        k=n%10;size=sizes[(n//10)%10];flavor=(n//100)%2
        data=(bytes([65+k])*size if flavor==0 else rng.randbytes(size));h=sha(data);repo=('fixture/jdx','fixture/foundry','fixture/rip','fixture/omnomity')[n%4];ident=identity(repo,1,h);frozen.update(len(data).to_bytes(4,'big')+data)
        effects={};cid,digest=transport.send(repo,1,io.BytesIO(data),lambda body,index:effects.setdefault(index+1,body) and index+1,ident)
        out=io.BytesIO();transport.retrieve(repo,1,cid,out,lambda a,b,c:effects[c],lambda _:None,receipt_check=lambda r:check(r['transfer']==ident,'identity'))
        check(out.getvalue()==data and digest==h,'roundtrip');p=json.loads(effects[1].split('\n',1)[1]);raw=part(data,ident);check(len(effects[1].encode())<=len(raw.encode()),'raw fallback');chosen+=len(effects[1].encode());raw_total+=len(raw.encode());totals[p.get('codec','raw')]+=1
        detail.write(wire(dict(n=n,repo=repo,size=size,flavor=flavor,digest=h,codec=p.get('codec','raw'),selected=len(effects[1].encode()),raw=len(raw.encode())))+'\n')
    check(sum(totals.values())==1000,'corpus census');emit('CORPUS',dict(cases=1000,seed=1262026,corpus_sha256=frozen.hexdigest(),choices=totals,chosen_bytes=chosen,raw_bytes=raw_total,exact_roundtrip=1000,scope='new native ITR/2 wire synthetic in-memory; not actual project integration or network'))

def main():
    p=argparse.ArgumentParser();p.add_argument('package',type=pathlib.Path);p.add_argument('--detail',type=pathlib.Path);p.add_argument('--worker-root');p.add_argument('--lease');p.add_argument('--stage',choices=STAGES);p.add_argument('--index',type=int);a=p.parse_args();package=a.package.resolve();check(sha(package.read_bytes())==PIN,'full package pin')
    sys.path.insert(0,str(package));import itr_finalization as runtime;import itr_transport as transport
    check(str(package) in runtime.__file__ and str(package) in transport.__file__,'package source')
    if a.worker_root:crash_worker(runtime,a);return
    check(a.detail is not None,'detail path');start=time.monotonic();emit('ENV',dict(platform=platform.system(),machine=platform.machine(),python=sys.version.split()[0],sqlite=sqlite3.sqlite_version,openssl=ssl.OPENSSL_VERSION,package=PIN))
    with tempfile.TemporaryDirectory(prefix='itr-acceptance-') as tmp,a.detail.open('x') as detail:
        root=pathlib.Path(tmp);d=fresh_root(root,'decisions');c=fresh_root(root,'crashes');corpus(transport,detail);decisions(runtime,d,detail);crashes(runtime,c,detail,package)
    emit('SUMMARY',dict(elapsed=round(time.monotonic()-start,3),detail_sha256=sha(a.detail.read_bytes()),detail_bytes=a.detail.stat().st_size,tests=3,exit=0))
if __name__=='__main__':main()
