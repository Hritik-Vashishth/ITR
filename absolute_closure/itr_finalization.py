"""R2: expiring local scopes and native, journaled ITR/2 HTTPS; research only."""
import argparse, contextlib, http.client, io, json, os, pathlib, re, sqlite3, ssl, sys, tempfile, time
from itr_ascension import private, locked
from itr_closure import reviewed_file
import itr_transport as transport
from itr_security import screen

HOST='api.github.com'; LIMIT=131072; TTL=900
class Held(ValueError): pass

def connect_db(path):
    d=sqlite3.connect(path,timeout=3)
    if d.execute('PRAGMA journal_mode=WAL').fetchone()[0]!='wal': d.close(); raise Held('journal')
    d.execute('PRAGMA synchronous=FULL'); return d

def route(repo,issue):
    if not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+',repo) or repo.split('/')[1] in ('.','..') or type(issue) is not int or not 1<=issue<2**63: raise Held('route')
    return '/repos/'+repo.lower()+'/issues/'+str(issue)

def open_lease(parent,repo,issue,ttl=TTL,owner=None,clock=time.time,mono=time.monotonic):
    route(repo,issue)
    if type(ttl) is not int or not 1<=ttl<=TTL or type(owner) is not int or owner<2: raise Held('lease bounds')
    parent=private(parent); root=pathlib.Path(tempfile.mkdtemp(prefix='lease-',dir=parent))
    with contextlib.closing(connect_db(root/'lease.db')) as d,d:
        d.execute('CREATE TABLE lease(repo,issue,owner,wall,mono,ttl,active)'); d.execute('INSERT INTO lease VALUES(?,?,?,?,?,?,1)',(repo.lower(),issue,owner,clock(),mono(),ttl))
    return root

def alive(pid):
    try: os.kill(pid,0); return True
    except OSError: return False

def state(root,close=False,clock=time.time,mono=time.monotonic,liveness=alive):
    with contextlib.closing(connect_db(root/'lease.db')) as d:
        repo,issue,owner,w,m,ttl,on=d.execute('SELECT * FROM lease').fetchone()
        now=clock(); elapsed=mono()-m
        valid=bool(on and not close and w<=now<w+ttl and 0<=elapsed<ttl and liveness(owner))
        if on and not valid:
            with d: d.execute('UPDATE lease SET active=0')
        return dict(repo=repo,issue=issue,owner=owner,active=valid,expires=w+ttl)

def lease_status(root,close=False):
    root=private(root)
    with locked(root.parent): return state(root,close)

class Native:
    """Fixed production host; injected verified loopback connection only in tests."""
    def __init__(self,token,connection=None,*,reuse_reads=False):
        if not token or len(token)>4096 or not re.fullmatch(r'[A-Za-z0-9_.~-]+',token): raise Held('credential unavailable')
        self._token=token; self._connection=connection or (lambda:http.client.HTTPSConnection(HOST,timeout=4,context=ssl.create_default_context())); self.requests=0; self._reuse_reads=bool(reuse_reads); self._read_conn=None; self._closed=False
    def close(self):
        self._closed=True
        if self._read_conn is not None:
            self._read_conn.close(); self._read_conn=None
    def __enter__(self): return self
    def __exit__(self,*exc): self.close()
    def request(self,method,path,body=None):
        if method not in ('GET','POST') or not path.startswith('/repos/') or any(x in path for x in ('\r','\n','?','#')): raise Held('request context')
        data=None if body is None else json.dumps({'body':body},separators=(',',':')).encode()
        if self._closed: raise Held('closed client')
        if self._reuse_reads and method!='GET': raise Held('read-only reuse session')
        if self._reuse_reads:
            if self._read_conn is None: self._read_conn=self._connection()
            conn=self._read_conn
        else: conn=self._connection()
        self.requests+=1
        ok=False
        try:
            conn.request(method,path,body=data,headers={'Authorization':'Bearer '+self._token,'Accept':'application/vnd.github+json','Content-Type':'application/json','User-Agent':'ITR-closure-r2','X-GitHub-Api-Version':'2022-11-28','Accept-Encoding':'identity'})
            res=conn.getresponse()
            if res.status!=(201 if method=='POST' else 200): raise Held('HTTP status held')
            if res.getheader('Content-Encoding','identity')!='identity': raise Held('encoding')
            b=res.read(LIMIT+1)
            if len(b)>LIMIT: raise Held('response size')
            obj=json.loads(b,object_pairs_hook=transport.unique,parse_constant=transport.constant)
            if type(obj) is not dict: raise Held('response shape')
            ok=True
            return obj
        except (OSError,http.client.HTTPException,ValueError) as exc:
            raise Held('native response held') from None
        finally:
            if not self._reuse_reads or not ok:
                conn.close()
                if self._reuse_reads: self._closed=True; self._read_conn=None
    def verify_repo(self,repo):
        q=self.request('GET','/repos/'+repo.lower())
        if q.get('private') is not True or q.get('visibility')!='private' or str(q.get('full_name','')).lower()!=repo.lower(): raise Held('private route')
    def comment(self,repo,issue,cid):
        if not transport.valid_id(cid): raise Held('comment id')
        q=self.request('GET','/repos/'+repo.lower()+'/issues/comments/'+str(cid))
        if not transport.valid_id(q.get('id')) or q.get('id')!=cid or str(q.get('issue_url','')).lower()!='https://'+HOST+route(repo,issue) or not isinstance(q.get('body'),str): raise Held('comment context')
        return q['body']
    def post(self,repo,issue,body):
        q=self.request('POST',route(repo,issue)+'/comments',body)
        if not transport.valid_id(q.get('id')) or str(q.get('issue_url','')).lower()!='https://'+HOST+route(repo,issue) or q.get('body')!=body: raise Held('post context')
        return q['id']

def native_send(root,path,expected,client,known=None):
    """One attempt per durable part; known-ID reconciliation is explicit, read-only."""
    root=private(root); parent=private(root.parent)
    with locked(parent):
        s=state(root)
        if not s['active']: return 'DENY',None
        repo,issue=s['repo'],s['issue']; data=reviewed_file(path,expected)
        if screen(io.BytesIO(data)): raise Held('sensitive-data rules')
        ident=transport.identity(repo,issue,expected); client.verify_repo(repo)
        with contextlib.closing(connect_db(parent/'native.db')) as d:
            d.execute('CREATE TABLE IF NOT EXISTS records(ident TEXT,idx INTEGER,body TEXT,cid INTEGER,acked INTEGER,PRIMARY KEY(ident,idx))'); d.commit()
            def emit(body,index):
                if not state(root)['active']: raise Held('lease expired')
                old=d.execute('SELECT body,cid,acked FROM records WHERE ident=? AND idx=?',(ident,index)).fetchone()
                if old:
                    if old[0]!=body: raise Held('journal conflict')
                    cid=old[1]
                    if cid is None:
                        if known is None or known[0]!=index: raise Held('unknown write; no retry')
                        cid=known[1]
                else:
                    if known is not None: raise Held('reconcile is read only')
                    with d: d.execute('INSERT INTO records VALUES(?,?,?,NULL,0)',(ident,index,body))
                    if not state(root)['active']: raise Held('lease expired')
                    cid=client.post(repo,issue,body)
                    with d: d.execute('UPDATE records SET cid=? WHERE ident=? AND idx=?',(cid,ident,index))
                if client.comment(repo,issue,cid)!=body: raise Held('readback mismatch')
                with d: d.execute('UPDATE records SET cid=?,acked=1 WHERE ident=? AND idx=?',(cid,ident,index))
                return cid
            cid,h=transport.send(repo,issue,io.BytesIO(data),emit,ident,screen=screen)
            out=io.BytesIO(); transport.retrieve(repo,issue,cid,out,client.comment,lambda _: (_ for _ in ()).throw(Held('v1 unexpected')),receipt_check=lambda r: transport.need(r.get('transfer')==ident,'identity'))
            if h!=expected or out.getvalue()!=data: raise Held('receipt bytes')
            return 'ACKED',cid

def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv==['version']: print('ITR Targeted Finalization R2; native scoped research candidate'); return 0
    if not argv or argv[0] not in ('lease-open','lease-status','lease-close','native-send','native-read'):
        from itr_closure import main as old_main
        return old_main(argv)
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='action',required=True)
    a=sub.add_parser('lease-open'); a.add_argument('parent',type=pathlib.Path); a.add_argument('repo'); a.add_argument('issue',type=int); a.add_argument('owner',type=int); a.add_argument('--ttl',type=int,default=TTL)
    for name in ('lease-status','lease-close','native-send'):
        a=sub.add_parser(name); a.add_argument('root',type=pathlib.Path)
        if name=='native-send': a.add_argument('file',type=pathlib.Path); a.add_argument('sha256'); a.add_argument('--reviewed',action='store_true',required=True); a.add_argument('--known',nargs=2,type=int)
    a=sub.add_parser('native-read'); a.add_argument('repo'); a.add_argument('issue',type=int); a.add_argument('receipt',type=int); a.add_argument('sha256')
    a=p.parse_args(argv)
    try:
        if a.action=='lease-open': print(open_lease(a.parent,a.repo,a.issue,a.ttl,a.owner)); return 0
        if a.action in ('lease-status','lease-close'): print(json.dumps(lease_status(a.root,a.action=='lease-close'),sort_keys=True)); return 0
        if a.action=='native-read':
            if not os.environ.get('GH_TOKEN'): print('NATIVE_WAN_HELD no existing GH_TOKEN'); return 3
            route(a.repo,a.issue); transport.need(transport.valid_hash(a.sha256),'digest'); c=Native(os.environ['GH_TOKEN']); c.verify_repo(a.repo); out=io.BytesIO()
            ident=transport.identity(a.repo,a.issue,a.sha256)
            transport.retrieve(a.repo,a.issue,a.receipt,out,c.comment,lambda _: (_ for _ in ()).throw(Held('v1 unexpected')),receipt_check=lambda r: transport.need(r.get('transfer')==ident and r.get('sha256')==a.sha256,'receipt context'))
            if transport.sha(out.getvalue())!=a.sha256: raise Held('receipt digest')
            print('NATIVE_WAN_VERIFIED',a.receipt,len(out.getvalue()),c.requests); return 0
        result,cid=native_send(a.root,a.file,a.sha256,Native(os.environ.get('GH_TOKEN','')),a.known); print(result,cid); return 0 if result=='ACKED' else 2
    except (ValueError,OSError,sqlite3.Error,KeyError,TypeError,AttributeError): print('ITR HELD; inspect local state, no automatic retry'); return 2
