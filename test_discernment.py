"""Isolated Discernment lab; no production imports or remote writes."""
import hashlib, json, os, pathlib, re, sqlite3, subprocess, sys, tempfile, time, unittest


def decide(method, status, retry_after=None, remaining=None, reset=None, now=0, attempt=0, cache_valid=False):
    """Conservative finite policy. Delay seconds, never auto-replay a write."""
    if method not in ('GET', 'HEAD', 'POST') or type(attempt) is not int or not 0 <= attempt <= 3:
        raise ValueError('policy input')
    if status == 200 and method != 'POST': return 'VERIFY', 0
    if status == 304 and method != 'POST': return ('VERIFY_CACHE' if cache_valid else 'HELD_CACHE'), 0
    if method == 'POST': return 'RECONCILE_ONLY', 0
    rate = status == 429 or (status == 403 and (retry_after is not None or remaining == '0'))
    if rate:
        if retry_after is not None:
            if not isinstance(retry_after, str) or not re.fullmatch(r'[0-9]{1,10}', retry_after): return 'HELD_HEADER', 0
            delay = max(1, int(retry_after))
        elif remaining == '0':
            if not isinstance(reset, str) or not re.fullmatch(r'[0-9]{1,10}', reset): return 'HELD_HEADER', 0
            delay = max(1, int(reset)-now+1)
        else: delay = 60 * 2**attempt
    elif status in (None, 500, 502, 503, 504):
        delay = 2**attempt
        if retry_after is not None:
            if not isinstance(retry_after,str) or not re.fullmatch(r'[0-9]{1,10}',retry_after): return 'HELD_HEADER',0
            delay = max(delay,int(retry_after))
    else: return 'HELD_STATUS', 0
    return ('RETRY_READ',delay) if attempt < 3 and delay <= 300 else ('HELD_BUDGET',0)


def sha(data): return hashlib.sha256(data).hexdigest()
def bind(repo,issue,digest): return sha(json.dumps([repo.lower(),issue,digest]).encode())


def verify(repo, issue, expected, receipt, data):
    """Exact byte and route-bound digest verification; caller supplies trusted route."""
    if type(issue) is not int or issue < 1 or not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+',repo) or type(data) is not bytes or not 0 < len(data) <= 128*1024*1024:
        return False
    if type(receipt) is not dict or not re.fullmatch(r'[0-9a-f]{64}',expected): return False
    return (type(receipt.get('bytes')) is int and receipt['bytes']==len(data) and sha(data)==expected==receipt.get('sha256') and bind(repo,issue,expected)==receipt.get('transfer'))


def connect(path,mode):
    db=sqlite3.connect(path,isolation_level=None)
    assert db.execute('PRAGMA journal_mode='+mode).fetchone()[0].upper()==mode
    db.execute('PRAGMA synchronous=FULL')
    db.execute('CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, state TEXT, receipt INTEGER)')
    return db


def child(path,mode,point):
    db=connect(path,mode)
    db.execute('BEGIN IMMEDIATE'); db.execute("UPDATE ledger SET state='UNCERTAIN' WHERE id=1")
    if point==0: os._exit(73)
    db.commit()
    if point==1: os._exit(73)
    db.execute('BEGIN IMMEDIATE'); db.execute("UPDATE ledger SET state='VERIFIED',receipt=99 WHERE id=1 AND state='UNCERTAIN'")
    if point==2: os._exit(73)
    db.commit(); os._exit(73)


def observe_fixture(mode, payload, n):
    """Deterministic body-byte and logical session counts; not network performance."""
    if mode not in ('fresh','reuse','conditional'): raise ValueError('mode')
    result=[]; cached=None
    for i in range(n):
        etag=sha(payload[i//4])
        status=304 if mode=='conditional' and cached==etag else 200
        body=b'' if status==304 else payload[i//4]
        result.append((status,len(body),1 if mode=='fresh' or i==0 else 0))
        cached=etag
    return result


class Tests(unittest.TestCase):
    def test_decision_matrix(self):
        for s in (None,200,201,304,400,401,403,404,408,429,500,502,503,504):
            for a in range(4): self.assertEqual(decide('POST',s,attempt=a),('RECONCILE_ONLY',0))
        cases=[(403,{},('HELD_STATUS',0)),(429,{},('RETRY_READ',60)),(429,{'retry_after':'120'},('RETRY_READ',120)),(429,{'retry_after':'301'},('HELD_BUDGET',0)),(403,{'remaining':'0','reset':'110','now':100},('RETRY_READ',11)),(429,{'retry_after':'bad'},('HELD_HEADER',0)),(503,{'retry_after':'90'},('RETRY_READ',90)),(502,{'attempt':3},('HELD_BUDGET',0)),(401,{},('HELD_STATUS',0)),(304,{},('HELD_CACHE',0)),(304,{'cache_valid':True},('VERIFY_CACHE',0)),(200,{},('VERIFY',0)),(None,{},('RETRY_READ',1))]
        for s,kw,expected in cases: self.assertEqual(decide('GET',s,**kw),expected)
        print('POLICY',json.dumps({'write_cases':56,'read_cases':len(cases),'automatic_write_retries':0}))
    def test_transport_fixture(self):
        payload=[bytes([i])*1024 for i in range(16)]; results={}
        for mode in ('fresh','reuse','conditional'):
            rows=observe_fixture(mode,payload,64)
            results[mode]={'requests':len(rows),'body_bytes':sum(r[1] for r in rows),'sessions':sum(r[2] for r in rows),'not_modified':sum(r[0]==304 for r in rows)}
        self.assertEqual(results['fresh']['body_bytes'],65536)
        self.assertEqual(results['reuse']['sessions'],1)
        self.assertEqual(results['conditional']['body_bytes'],16384)
        self.assertEqual(results['conditional']['not_modified'],48)
        print('TRANSPORT_FIXTURE',json.dumps(results))
    def test_crash_boundaries(self):
        expected=[('QUEUED',None),('UNCERTAIN',None),('UNCERTAIN',None),('VERIFIED',99)]; rows=[]
        for mode in ('DELETE','WAL'):
            for point in range(4):
                with tempfile.TemporaryDirectory() as d:
                    p=str(pathlib.Path(d)/'q.db'); db=connect(p,mode); db.execute("INSERT INTO ledger VALUES(1,'QUEUED',NULL)"); db.close()
                    t=time.monotonic_ns(); proc=subprocess.run([sys.executable,'-B',__file__,'--child',p,mode,str(point)],timeout=15,capture_output=True); elapsed=time.monotonic_ns()-t
                    self.assertEqual(proc.returncode,73); db=connect(p,mode); actual=db.execute('SELECT state,receipt FROM ledger').fetchone(); self.assertEqual(actual,expected[point]); self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok'); db.close(); rows.append({'mode':mode,'boundary':point,'state':actual[0],'child_ns':elapsed})
        print('CRASH_MATRIX',json.dumps(rows))
    def test_verification_contract(self):
        data=b'fresh binary\x00\xff'; h=sha(data); r={'bytes':len(data),'sha256':h,'transfer':bind('owner/repo',7,h)}
        self.assertTrue(verify('OWNER/REPO',7,h,r,data))
        for repo,issue,digest,receipt,payload in [('owner/other',7,h,r,data),('owner/repo',8,h,r,data),('owner/repo',7,'0'*64,r,data),('owner/repo',7,h,dict(r,bytes=True),data),('owner/repo',7,h,dict(r,transfer='0'*64),data),('owner/repo',7,h,r,data+b'x')]:
            self.assertFalse(verify(repo,issue,digest,receipt,payload))
        print('CONTRACT',json.dumps({'accepted':1,'rejected':6}))

if __name__=='__main__':
    if len(sys.argv)==5 and sys.argv[1]=='--child': child(sys.argv[2],sys.argv[3],int(sys.argv[4]))
    unittest.main(verbosity=2)
