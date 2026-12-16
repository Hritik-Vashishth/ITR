"""ITR-WITNESS/2 independent-authority protocol. Separate administration required.
No automatic replay, retry, bootstrap or re-pin. Local fixtures do not close G07.
"""
import argparse, base64, contextlib, fcntl, hashlib, json, os, pathlib, re, secrets, selectors, sqlite3, stat, subprocess, sys, tempfile, time
GENESIS = '0'*64
MAX = 32768
PROTOCOL = 'ITR-WITNESS/2'
HOLD = 'WITNESS_HELD'
KEY_LIMIT = 16384

def need(ok):
    if not ok: raise ValueError(HOLD)

def wire(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def digest(data): return hashlib.sha256(data).hexdigest()

def hex64(s): return isinstance(s,str) and re.fullmatch('[0-9a-f]{64}',s) is not None

def strict(b):
    need(isinstance(b,bytes) and 0<len(b)<=MAX)
    def unique(pairs):
        x={}
        for k,v in pairs:
            need(k not in x)
            x[k]=v
        return x
    return json.loads(b,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError(HOLD)))

def scope_ok(scope): return isinstance(scope,str) and re.fullmatch('[A-Za-z0-9_.-]{1,64}',scope) is not None

def secure_file(path,maximum=MAX,private=True):
    path=pathlib.Path(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and (not private or s.st_uid==os.getuid() and not s.st_mode&0o077))
        b=f.read(maximum+1)
    need(0<len(b)<=maximum)
    return b

def directory(path):
    p=pathlib.Path(path)
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077)
    return p

def openssl(args,data):
    try:
        p=subprocess.run(['openssl',*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=5)
        need(len(p.stdout)<=MAX)
        return p.stdout
    except (OSError,subprocess.SubprocessError) as e: raise ValueError(HOLD) from e

def public_of(key):
    # Pass immutable verified bytes; do not re-open a caller-selectable path in openssl.
    private=secure_file(key,KEY_LIMIT)
    pub=openssl(['pkey','-pubout'],private)
    need(len(pub)<=KEY_LIMIT)
    return pub

def sign(key,value):
    private=secure_file(key,KEY_LIMIT)
    with tempfile.TemporaryDirectory() as d:
        target=pathlib.Path(d)/'private.pem'
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f: f.write(private)
        return base64.b64encode(openssl(['dgst','-sha256','-sign',str(target)],wire(value))).decode('ascii')

def verify(pub,pin,value,sig):
    need(isinstance(pub,bytes) and 0<len(pub)<=KEY_LIMIT and digest(pub)==pin)
    need(isinstance(sig,str) and 0<len(sig)<=8192)
    try: signature=base64.b64decode(sig,validate=True)
    except Exception as e: raise ValueError(HOLD) from e
    with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d); (p/'pub').write_bytes(pub); (p/'sig').write_bytes(signature)
        openssl(['dgst','-sha256','-verify',str(p/'pub'),'-signature',str(p/'sig')],wire(value))

def checkpoint(scope,root=GENESIS,epoch=1,seq=0,pin=None):
    need(scope_ok(scope) and hex64(root) and hex64(pin))
    need(type(epoch) is int and 1<=epoch<2**63 and type(seq) is int and 0<=seq<2**63)
    return dict(scope=scope,root=root,epoch=epoch,seq=seq,pin=pin)

def validate_head(h):
    need(type(h) is dict and set(h)=={'scope','root','epoch','seq','pin'})
    return checkpoint(**h)

def message(kind,head,nonce,event=None,new_pin=None):
    validate_head(head); need(hex64(nonce) and kind in ('status','advance','rotate'))
    need((kind=='status' and event is None and new_pin is None)
         or (kind=='advance' and hex64(event) and new_pin is None)
         or (kind=='rotate' and event is None and hex64(new_pin) and new_pin!=head['pin']))
    return dict(protocol=PROTOCOL,kind=kind,head=head,nonce=nonce,event=event,new_pin=new_pin)

def request_check(req):
    need(type(req) is dict and set(req)=={'protocol','kind','head','nonce','event','new_pin'} and req['protocol']==PROTOCOL)
    return message(req['kind'],req['head'],req['nonce'],req['event'],req['new_pin'])

def transition(req):
    h=req['head']; k=req['kind']
    if k=='status': return h
    new=digest(wire([PROTOCOL,req]))
    return checkpoint(h['scope'],new,h['epoch']+(k=='rotate'),h['seq']+1,req['new_pin'] if k=='rotate' else h['pin'])

def dbpath(admin): return directory(admin)/'authority.db'

def connect(admin):
    path=dbpath(admin)
    # Fail closed if absent/unsafe; never implicit reinitialization.
    s=path.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077 and 0<s.st_size<=8*1024*1024)
    c=sqlite3.connect(path.resolve().as_uri()+'?mode=rw',uri=True,timeout=5,isolation_level=None)
    try: c.execute('PRAGMA synchronous=FULL')
    except BaseException: c.close();raise
    return c

def enroll(admin,scope,key):
    """Explicit one-time enrollment; existing DB cannot be reset."""
    admin=directory(admin);pub=public_of(key); h=checkpoint(scope,pin=digest(pub)); path=dbpath(admin)
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
    with contextlib.closing(sqlite3.connect(path,isolation_level=None)) as c:
        c.execute('PRAGMA synchronous=FULL')
        c.executescript('CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1), value BLOB NOT NULL); CREATE TABLE nonces(nonce TEXT PRIMARY KEY);')
        c.execute('INSERT INTO head VALUES(1,?)',(wire(h),))
    syncdir(admin)
    return h,pub

def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def authority(admin,key,request,new_key=None):
    """One-shot forced-command endpoint. No signature for stale/mismatched state.
    Rotate only through a separately approved administrator invocation with both keys.
    """
    req=request_check(request);old_pub=public_of(key)
    with contextlib.closing(connect(admin)) as c:
        c.execute('BEGIN IMMEDIATE')
        try:
            row=c.execute('SELECT value FROM head WHERE id=1').fetchone();need(row is not None)
            actual=validate_head(strict(row[0]))
            need(actual==req['head'] and digest(old_pub)==actual['pin'])
            need(c.execute('SELECT 1 FROM nonces WHERE nonce=?',(req['nonce'],)).fetchone() is None)
            nxt=transition(req);value=dict(protocol=PROTOCOL,request=req,next=nxt)
            receipt=dict(value=value,signature=sign(key,value),next_signature=None)
            # Check that signatures verify before any commit (including key-file swaps).
            verify(old_pub,actual['pin'],value,receipt['signature'])
            if req['kind']=='rotate':
                need(new_key is not None)
                new_pub=public_of(new_key);need(digest(new_pub)==req['new_pin'])
                receipt['next_signature']=sign(new_key,value)
                verify(new_pub,req['new_pin'],value,receipt['next_signature'])
            else:need(new_key is None)
            c.execute('INSERT INTO nonces VALUES(?)',(req['nonce'],))
            if req['kind']!='status':c.execute('UPDATE head SET value=? WHERE id=1',(wire(nxt),))
            c.commit();return receipt
        except BaseException:
            if c.in_transaction:c.rollback()
            raise

def verify_receipt(req,receipt,pub,next_pub=None):
    need(type(receipt) is dict and set(receipt)=={'value','signature','next_signature'})
    expected=dict(protocol=PROTOCOL,request=req,next=transition(req));need(receipt['value']==expected)
    verify(pub,req['head']['pin'],expected,receipt['signature'])
    if req['kind']=='rotate':
        need(next_pub is not None and receipt['next_signature'] is not None)
        verify(next_pub,req['new_pin'],expected,receipt['next_signature'])
    else:need(receipt['next_signature'] is None and next_pub is None)
    return expected['next']

def atomic(path,content,create=False):
    parent=directory(path.parent)
    fd,tmp=tempfile.mkstemp(prefix='.witness-',dir=parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(content);f.flush();os.fsync(f.fileno())
        if create: os.link(tmp,path)
        else: os.replace(tmp,path)
        syncdir(parent)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def enroll_client(client,h,pub):
    client=directory(client);h=validate_head(h)
    need(h['root']==GENESIS and h['seq']==0 and h['epoch']==1 and digest(pub)==h['pin'])
    atomic(client/'checkpoint.json',wire(h),create=True)

@contextlib.contextmanager
def locked(client):
    client=directory(client)
    fd=os.open(client/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077)
        fcntl.flock(fd,fcntl.LOCK_EX);yield client
    finally:os.close(fd)

def transact(client,pub,peer,event=None,next_pub=None):
    """Status uses a fresh challenge. If remote is down, behind, ahead or conflicts,
    never dispatch. Advance before effects; ambiguous outcomes require adjudication.
    """
    with locked(client) as c:
        h=validate_head(strict(secure_file(c/'checkpoint.json')))
        need(digest(pub)==h['pin'])
        need(not (c/'intent.json').exists())
        status=message('status',h,secrets.token_hex(32))
        verify_receipt(status,peer(status),pub)
        if next_pub is not None:need(event is None)
        if event is None and next_pub is None:return h
        req=message('rotate' if next_pub is not None else 'advance',h,secrets.token_hex(32),event,digest(next_pub) if next_pub is not None else None)
        atomic(c/'intent.json',wire(req),create=True)
        receipt=peer(req) # unknown outcome: retain intent and hold on all further attempts
        nxt=verify_receipt(req,receipt,pub,next_pub)
        atomic(c/'checkpoint.json',wire(nxt))
        (c/'intent.json').unlink();syncdir(c)
        return nxt

def guarded_dispatch(client,pub,peer,event,dispatch):
    """Opt-in witnessed operation gate. The effect itself is not exactly-once
    by this function; callers must also retain their effect-specific journal."""
    need(hex64(event) and callable(dispatch))
    h=transact(client,pub,peer,event=event)
    return dispatch(h)

def ssh_peer(host):
    """Pinned SSH host key required; administrator-configured forced command receives JSON.
    No shell command, no agent forwarding, no implicit host-key acceptance.
    """
    need(isinstance(host,str) and re.fullmatch(r'[A-Za-z0-9_.-]+(?:@[A-Za-z0-9_.-]+)?',host) and not host.startswith('-'))
    def call(req):
        proc=None
        try:
            proc=subprocess.Popen(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-T',host],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            raw=wire(req);need(len(raw)<=4096)
            deadline=time.monotonic()+20
            proc.stdin.write(raw);proc.stdin.close()
            result=bytearray()
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                while True:
                    remaining=deadline-time.monotonic();need(remaining>0)
                    if not sel.select(remaining):raise ValueError(HOLD)
                    b=os.read(proc.stdout.fileno(),min(4096,MAX+1-len(result)))
                    if not b:break
                    result.extend(b);need(len(result)<=MAX)
            need(proc.wait(timeout=max(0,deadline-time.monotonic()))==0)
            return strict(bytes(result))
        except (OSError,subprocess.SubprocessError) as e:raise ValueError(HOLD) from e
        finally:
            if proc is not None:
                if proc.poll() is None:proc.kill();proc.wait()
                proc.stdin.close();proc.stdout.close()
    return call

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='action',required=True)
    a=sub.add_parser('admin-enroll');a.add_argument('directory');a.add_argument('scope');a.add_argument('private_key')
    a=sub.add_parser('admin-serve');a.add_argument('directory');a.add_argument('private_key');a.add_argument('--next-private-key')
    a=sub.add_parser('client-enroll');a.add_argument('directory');a.add_argument('checkpoint');a.add_argument('public_key')
    a=sub.add_parser('client-check');a.add_argument('directory');a.add_argument('public_key');a.add_argument('ssh_host');a.add_argument('--event');a.add_argument('--next-public-key')
    args=p.parse_args()
    if args.action=='admin-enroll':
        h,pub=enroll(args.directory,args.scope,args.private_key);print(wire(h).decode());return
    if args.action=='admin-serve':
        req=strict(sys.stdin.buffer.read(MAX+1));print(wire(authority(args.directory,args.private_key,req,args.next_private_key if req['kind']=='rotate' else None)).decode());return
    pub=secure_file(args.public_key,KEY_LIMIT,private=False)
    if args.action=='client-enroll':
        enroll_client(args.directory,strict(pathlib.Path(args.checkpoint).read_bytes()),pub);return
    next_pub=secure_file(args.next_public_key,KEY_LIMIT,private=False) if args.next_public_key else None
    print(wire(transact(args.directory,pub,ssh_peer(args.ssh_host),args.event,next_pub)).decode())

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,sqlite3.Error,KeyError,TypeError,subprocess.SubprocessError):
        print(HOLD,file=sys.stderr);sys.exit(3)
