#!/usr/bin/env python3
"""New native-format rejection and real native SQLite fault probes. No WAN."""
import argparse,base64,contextlib,hashlib,io,json,os,pathlib,random,sqlite3,sys,tempfile,tracemalloc,zlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from test_acceptance_targeted import PIN,Receiver,db,check,sha,wire,identity,REPO,ISSUE,integrity,journal
def emit(n,x):print(n,wire(x),flush=True)
def mutate(transport):
    data=b'A'*24000+b'B';h=sha(data);ident=identity(REPO,ISSUE,h);parts={}
    def store(body,index):parts[index+1]=body;return index+1
    cid,digest=transport.send(REPO,ISSUE,io.BytesIO(data),store,ident);check(cid==3 and digest==h,'two-part boundary')
    out=io.BytesIO();transport.retrieve(REPO,ISSUE,cid,out,lambda a,b,c:parts[c],lambda _:None,receipt_check=lambda r:check(r['transfer']==ident,'route'));check(out.getvalue()==data,'24001-byte exact rebuild')
    def changed(cid,**kw):
        header,v=parts[cid].split('\n',1);x=json.loads(v);x.update(kw);return header+'\n'+wire(x)
    cases=[
      ('receipt-byte-cap',3,changed(3,bytes=128*1024*1024+1),0),
      ('receipt-part-cap',3,changed(3,parts=5594),0),
      ('receipt-wrong-route',3,changed(3,transfer='0'*64),0),
      ('receipt-wrong-length',3,changed(3,bytes=1),0),
      ('receipt-duplicate-key',3,parts[3][:-1]+',"bytes":24001}',0),
      ('reordered-part',2,changed(2,index=1),1),
      ('cycle-predecessor',2,changed(2,previous=2),1),
      ('wrong-part-transfer',2,changed(2,transfer='0'*64),1),
      ('wrong-part-digest',2,changed(2,sha256='0'*64),1),
      ('invalid-base64',2,changed(2,base64='%%%'),1),
      ('encoded-cap',2,changed(2,base64='A'*32004),1),
      ('oversized-record',2,changed(2,base64='A'*65537),1),
      ('decoder-expansion-cap',2,changed(2,codec='zlib',base64=base64.b64encode(zlib.compress(b'B'*1000000)).decode()),1),
      ('decoder-trailing-data',2,changed(2,codec='zlib',base64=base64.b64encode(zlib.compress(b'B')+b'tail').decode()),1),
      ('unsupported-codec',2,changed(2,codec='other'),1),
      ('final-predecessor',1,changed(1,previous=2),2),
      ('invalid-full-digest',3,changed(3,sha256='0'*64,transfer=identity(REPO,ISSUE,'0'*64)),0),
    ]
    results=[]
    for name,index,replacement,min_reads in cases:
        q=dict(parts);q[index]=replacement;read=[];sink=io.BytesIO()
        def fetch(a,b,c):read.append(c);return q[c]
        tracemalloc.start()
        try:
            transport.retrieve(REPO,ISSUE,3,sink,fetch,lambda _:None,receipt_check=lambda r:check(r['transfer']==ident,'receipt route'))
        except (ValueError,KeyError,AssertionError) as e:error=type(e).__name__
        else:raise AssertionError('admitted '+name)
        finally:_,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
        check(sink.getvalue()==b'','partial output '+name);check(len(read)-1>=min_reads,'read boundary')
        if min_reads==0:check(len(read)==1,'failed receipt must not fetch parts')
        results.append(dict(name=name,reads=len(read),peak_python_bytes=peak,error=error))
    emit('NATIVE_MUTATIONS',dict(cases=len(results),two_part_bytes=len(data),no_partial_output=True,results=results,scope='bounded selected mutations; traced Python allocator only, not RSS or full-cap qualification'))
def storage(runtime):
    results=[]
    for kind in ('corrupt-header','sqlite-full'):
        with tempfile.TemporaryDirectory(prefix='itr-storage-') as tmp:
            r=pathlib.Path(tmp);lease=runtime.open_lease(r,REPO,ISSUE,owner=os.getpid());p=r/'input';p.write_bytes(random.Random(451).randbytes(8192));h=sha(p.read_bytes());client=Receiver(r);path=r/'native.db';old=runtime.connect_db
            if kind=='corrupt-header':path.write_bytes(b'not a sqlite database\x00'*100)
            else:
                journal(path)
                def limited(q):
                    d=old(q)
                    if pathlib.Path(q)==path:
                        n=d.execute('PRAGMA page_count').fetchone()[0];check(d.execute('PRAGMA max_page_count='+str(n)).fetchone()==(n,),'real page limit')
                    return d
                runtime.connect_db=limited
            try:runtime.native_send(lease,p,h,client)
            except sqlite3.Error as e:error=e.sqlite_errorname
            else:raise AssertionError('fault admitted '+kind)
            finally:runtime.connect_db=old
            check(error==('SQLITE_NOTADB' if kind=='corrupt-header' else 'SQLITE_FULL'),error);effects,posts=client.census();check(not effects and posts==0,'no effect');check(integrity(client.path),'receiver integrity')
            if kind=='sqlite-full':check(integrity(path),'journal integrity after FULL')
            runtime.lease_status(lease,True);results.append(dict(fault=kind,error=error,post_attempts=posts,effects=len(effects),journal_integrity='ok' if kind=='sqlite-full' else 'intentionally corrupt'))
    emit('STORAGE_FAULTS',dict(results=results,scope='actual SQLite NOTADB and FULL at native journal, not filesystem/power failure'))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('package',type=pathlib.Path);a=p.parse_args();q=a.package.resolve();check(sha(q.read_bytes())==PIN,'package pin');sys.path.insert(0,str(q));import itr_transport,itr_finalization
    mutate(itr_transport);storage(itr_finalization);emit('BOUNDARIES',dict(exit=0))
