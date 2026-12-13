"""Isolated research: bounded read-only reconciliation and transport observation."""
import hashlib, json, os, pathlib, sqlite3, time, subprocess, sys

MAX = 128 * 1024 * 1024

def identity(repo, issue, digest):
    return hashlib.sha256(json.dumps([repo.lower(), issue, digest]).encode()).hexdigest()

def recover(body, discover, read, *, attempts=3, pause=time.sleep):
    """Only exact positive remote evidence permits recovery. Never posts."""
    if type(attempts) is not int or not 1 <= attempts <= 5:
        raise ValueError('retry bound')
    for i in range(attempts):
        try:
            ids = discover(body)
            if type(ids) is not list or any(type(x) is not int or x <= 0 for x in ids):
                return 'HELD_INVALID', None
            if len(ids) > 1: return 'HELD_DUPLICATE', None
            if len(ids) == 1:
                if read(ids[0]) == body: return 'VERIFIED', ids[0]
                return 'HELD_MISMATCH', None
        except (TimeoutError, ConnectionError):
            pass
        if i + 1 < attempts: pause(min(0.1 * 2**i, 0.4))
    return 'HELD_UNKNOWN', None

class Ledger:
    """Independent SQLite candidate; single logical owner, multiple processes."""
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.execute('PRAGMA synchronous=EXTRA')
        self.db.execute('CREATE TABLE IF NOT EXISTS q (id TEXT PRIMARY KEY, repo TEXT, issue INTEGER, data BLOB, state TEXT, receipt INTEGER)')
    def close(self): self.db.close()
    def put(self, repo, issue, data):
        if not isinstance(repo,str) or not repo or type(issue) is not int or issue < 1 or type(data) is not bytes or not 0 < len(data) <= MAX:
            raise ValueError('payload')
        repo=repo.lower(); key=identity(repo,issue,hashlib.sha256(data).hexdigest())
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT repo,issue,data FROM q WHERE id=?',(key,)).fetchone()
            if row is None: self.db.execute('INSERT INTO q VALUES(?,?,?,?,?,NULL)',(key,repo,issue,data,'QUEUED'))
            elif row != (repo,issue,data): raise ValueError('identity conflict')
            self.db.commit()
        except BaseException: self.db.rollback(); raise
        return key
    def begin(self,key):
        return self.db.execute("UPDATE q SET state='UNCERTAIN' WHERE id=? AND state='QUEUED'",(key,)).rowcount == 1
    def confirm(self,key,receipt,verified_bytes):
        if type(receipt) is not int or receipt <= 0: raise ValueError('receipt')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT repo,issue,data,state,receipt FROM q WHERE id=?',(key,)).fetchone()
            if row is None or row[2] != verified_bytes or identity(row[0],row[1],hashlib.sha256(row[2]).hexdigest()) != key: raise ValueError('readback')
            if row[3]=='VERIFIED' and row[4]==receipt: pass
            elif row[3]=='UNCERTAIN': self.db.execute("UPDATE q SET state='VERIFIED',receipt=? WHERE id=?",(receipt,key))
            else: raise ValueError('transition')
            self.db.commit()
        except BaseException: self.db.rollback(); raise

def timed_reads(read, count=5):
    if type(count) is not int or not 1 <= count <= 10: raise ValueError('count')
    observations=[]
    for _ in range(count):
        start=time.monotonic_ns()
        try: read(); status='OK'
        except (OSError, ValueError, subprocess.SubprocessError): status='FAILED'
        observations.append({'status':status,'ns':time.monotonic_ns()-start})
    return observations

def wan_probe():
    """Explicit owner-only, read-only fixed continuity receipt. No credentials printed."""
    repo='Hritik-Vashishth/JDX'; issue=1; cid=7674013825
    expected='e74b8cb838f9b189342f700ba029d2e07752bbb4076ad1e6122cd774ccb61f62'
    def gh(path):
        return json.loads(subprocess.run(['gh','api','--hostname','github.com',path],capture_output=True,check=True,timeout=30).stdout)
    def read():
        obj=gh('repos/'+repo+'/issues/comments/'+str(cid))
        if obj.get('issue_url','').lower()!=('https://api.github.com/repos/'+repo+'/issues/1').lower(): raise ValueError('route')
        header,raw=obj['body'].split('\n',1); receipt=json.loads(raw)
        if header!='ITR/2 RECEIPT' or receipt.get('sha256')!=expected or receipt.get('transfer')!=identity(repo,issue,expected): raise ValueError('receipt')
    meta=gh('repos/'+repo)
    if meta.get('private') is not True or meta.get('visibility')!='private' or meta.get('full_name','').lower()!=repo.lower(): raise ValueError('private route')
    result=timed_reads(read)
    print('WAN_READ_ONLY',json.dumps(result))
    return 0 if all(x['status']=='OK' for x in result) else 1

if __name__=='__main__':
    if sys.argv[1:]==['--wan']: sys.exit(wan_probe())
    raise SystemExit('explicit --wan required')
