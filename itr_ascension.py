"""Opt-in local research runtime. No network, capture, installation or release."""
import argparse, contextlib, fcntl, hashlib, hmac, json, os, pathlib, sqlite3, stat, time
from ascension_codec import encode, parts, assemble, decide

PROJECTS = ('JDX', 'Foundry', 'RIP', 'OMNOMITY')
ROUTES = ('local-a', 'local-b')
CAP = 8192

def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def private(path):
    path = pathlib.Path(path)
    path.mkdir(mode=0o700, parents=False, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise ValueError('private owned directory required')
    return path

@contextlib.contextmanager
def locked(path):
    fd = os.open(path/'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode): raise ValueError('lock type')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def db(path):
    d = sqlite3.connect(path, timeout=3)
    if d.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
        d.close(); raise ValueError('journal mode')
    d.execute('PRAGMA synchronous=FULL')
    d.execute('CREATE TABLE IF NOT EXISTS records(slot TEXT PRIMARY KEY, digest TEXT NOT NULL, state TEXT NOT NULL, payload BLOB)')
    d.commit()
    return d

def admit(frame, tag, key, route):
    if not hmac.compare_digest(tag,hmac.digest(key,frame,'sha256')): raise ValueError('authentication')
    return assemble(parts(frame,route),route)

class Relay:
    def __init__(self, root):
        self.root = private(root)
        self.posts = self.reads = 0
        # Explicit local research identity; not an independent trust anchor.
        keyfile = self.root/'key'
        try:
            fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as f:
                f.write(os.urandom(32)); f.flush(); os.fsync(f.fileno())
        fd = os.open(keyfile, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as f:
            s = os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
                raise ValueError('key permissions')
            self.key = f.read(33)
        if len(self.key) != 32: raise ValueError('key size')
    def transfer(self, project, route, serial, data, *, authorized, fault=None):
        if type(authorized) is not bool or decide(authorized, True, True, False, False, False, False, False) == 'DENY': return 'DENY'
        if project not in PROJECTS or route not in ROUTES or type(serial) is not int or not 0 <= serial < 1000000: return 'HELD_CONTEXT'
        if not isinstance(data, bytes) or len(data) > CAP: return 'HELD_SIZE'
        if fault not in (None, 'before', 'after', 'conflict'): raise ValueError('fault')
        slot = digest(wire([project, serial]))  # cross-route logical identity
        routeid = wire([project, route]); expected = digest(data)
        with locked(self.root), contextlib.closing(db(self.root/'sender.db')) as sender, contextlib.closing(db(self.root/'receiver.db')) as receiver:
            old = sender.execute('SELECT digest,state FROM records WHERE slot=?',(slot,)).fetchone()
            if old and old[0] != expected: return 'HELD_CONFLICT'
            if old is None:
                with sender: sender.execute('INSERT INTO records VALUES(?,?,?,NULL)',(slot,expected,'INTENT'))
                frame = encode(data, routeid)
                key = hmac.digest(self.key, routeid, 'sha256')
                tag = hmac.digest(key, frame, 'sha256')
                decoded = admit(frame,tag,key,routeid)
                if decoded != data: return 'HELD_BODY'
                self.posts += 1
                if fault != 'before':
                    actual = b'conflict' if fault == 'conflict' else decoded
                    with receiver: receiver.execute('INSERT OR IGNORE INTO records VALUES(?,?,?,?)',(slot,digest(actual),'EFFECT',actual))
            self.reads += 1
            row = receiver.execute('SELECT digest,payload FROM records WHERE slot=?',(slot,)).fetchone()
            if row is None: return 'HELD_UNKNOWN'
            if row != (expected,data): return 'HELD_CONFLICT'
            with sender: sender.execute('UPDATE records SET state=? WHERE slot=?',('ACKED',slot))
            return 'ALREADY_ACKED' if old and old[1]=='ACKED' else 'ACKED'

def endurance(root, seconds=86400, count=1000):
    """Resume deterministic transfers; a restart resets the continuous soak clock."""
    if type(seconds) is not int or seconds < 1 or type(count) is not int or not 1 <= count <= 10000: raise ValueError('bounds')
    root = private(root)
    start = time.monotonic()
    with locked(private(root/'campaign')):
        relay = Relay(root/'data')
        acknowledged = 0
        for i in range(count):
            project = PROJECTS[i%4]; route = ROUTES[(i//4)%2]
            data = wire([project,i,'synthetic'])
            result = relay.transfer(project,route,i,data,authorized=True)
            if result not in ('ACKED','ALREADY_ACKED'): raise ValueError('held: '+result)
            acknowledged += 1
            if (i+1)%100==0: print('PROGRESS',i+1,flush=True)
            # Spread work across the requested elapsed interval, with bounded sleep.
            target = start + seconds*(i+1)/count
            while time.monotonic()<target: time.sleep(min(1,max(0,target-time.monotonic())))
        elapsed = time.monotonic()-start
        with contextlib.closing(db(relay.root/'sender.db')) as a, contextlib.closing(db(relay.root/'receiver.db')) as b:
            if a.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or b.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('integrity')
        return dict(acknowledged=acknowledged,posts=relay.posts,readbacks=relay.reads,elapsed=elapsed,duration_24h=elapsed>=86400,continuous_24h=elapsed>=86400 and relay.posts>=1000,scope='local-fixture-only')

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('version'); s=sub.add_parser('soak'); s.add_argument('root',type=pathlib.Path); s.add_argument('--seconds',type=int,default=86400); s.add_argument('--count',type=int,default=1000)
    r=sub.add_parser('relay'); r.add_argument('root',type=pathlib.Path); r.add_argument('project',choices=PROJECTS); r.add_argument('route',choices=ROUTES); r.add_argument('serial',type=int); r.add_argument('file',type=pathlib.Path); r.add_argument('--reviewed',action='store_true',required=True)
    a=p.parse_args(argv)
    if a.action=='version': print('ITR Ascension research candidate VI; local only'); return 0
    if a.action=='relay':
        fd=os.open(a.file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError('regular file required')
            data=f.read(CAP+1)
        result=Relay(a.root).transfer(a.project,a.route,a.serial,data,authorized=a.reviewed)
        print(result); return 0 if result in ('ACKED','ALREADY_ACKED') else 2
    print(json.dumps(endurance(a.root,a.seconds,a.count),sort_keys=True),flush=True); return 0
