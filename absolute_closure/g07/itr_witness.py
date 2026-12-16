"""External witness protocol. Administrator must keep signing key/database separately.
No automatic retries or reset; signed grants are not release authorization.
"""
import contextlib, base64, hashlib, json, pathlib, re, sqlite3, subprocess, tempfile
GENESIS='0'*64
def wire(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(b): return hashlib.sha256(b).hexdigest()
def check(ok):
    if not ok: raise ValueError('WITNESS_HELD')
def request(scope,parent,epoch,nonce,event):
    check(isinstance(scope,str) and re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}',scope))
    check(all(isinstance(x,str) and re.fullmatch('[0-9a-f]{64}',x) for x in (parent,nonce,event)))
    check(type(epoch) is int and 1<=epoch<2**63)
    return dict(scope=scope,parent=parent,epoch=epoch,nonce=nonce,event=event)
def openssl(args,data):
    return subprocess.run(['openssl',*args],input=data,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,check=True,timeout=5).stdout
def advance(db,key,req):
    """Witness-side CAS. Losing or ambiguous client request must HOLD, never replay."""
    req=request(**req)
    root=digest(wire(['ITR-WITNESS/1',req]))
    with contextlib.closing(sqlite3.connect(db,timeout=5,isolation_level=None)) as c:
        c.execute('PRAGMA synchronous=FULL')
        c.execute('CREATE TABLE IF NOT EXISTS heads(scope TEXT PRIMARY KEY, root TEXT, epoch INTEGER)')
        c.execute('CREATE TABLE IF NOT EXISTS nonces(scope TEXT, nonce TEXT, PRIMARY KEY(scope,nonce))')
        c.execute('BEGIN IMMEDIATE')
        try:
            old=c.execute('SELECT root,epoch FROM heads WHERE scope=?',(req['scope'],)).fetchone()
            parent,epoch=old or (GENESIS,0)
            check(req['parent']==parent and req['epoch'] in (epoch,epoch+1))
            check(not c.execute('SELECT 1 FROM nonces WHERE scope=? AND nonce=?',(req['scope'],req['nonce'])).fetchone())
            value=dict(protocol='ITR-WITNESS/1',request=req,root=root)
            sig=openssl(['dgst','-sha256','-sign',str(key)],wire(value))
            c.execute('INSERT INTO nonces VALUES(?,?)',(req['scope'],req['nonce']))
            c.execute('INSERT INTO heads VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET root=excluded.root,epoch=excluded.epoch',(req['scope'],root,req['epoch']))
            c.commit()
            return dict(value=value,signature=base64.b64encode(sig).decode('ascii'))
        except BaseException:
            c.rollback(); raise
def verify(public_key,key_pin,expected,receipt):
    """Client-side exact fresh challenge binding and out-of-band public-key pin."""
    expected=request(**expected)
    check(type(receipt) is dict and set(receipt)=={'value','signature'})
    value=dict(protocol='ITR-WITNESS/1',request=expected,root=digest(wire(['ITR-WITNESS/1',expected])))
    check(receipt['value']==value)
    key=pathlib.Path(public_key).read_bytes()
    check(0<len(key)<=16384 and digest(key)==key_pin)
    encoded=receipt['signature']; check(isinstance(encoded,str) and len(encoded)<=8192)
    sig=base64.b64decode(encoded,validate=True)
    with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d); (p/'key').write_bytes(key); (p/'sig').write_bytes(sig)
        try: openssl(['dgst','-sha256','-verify',str(p/'key'),'-signature',str(p/'sig')],wire(value))
        except (OSError,subprocess.SubprocessError) as e: raise ValueError('WITNESS_HELD') from e
    return value['root']
