"""Offline synthetic Relay Optimization benchmarks; no live API calls."""
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import re
import socket
import sqlite3
import statistics
import sys
import tempfile
import time
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import itr_relay_lab as r

A,B,C='owner/alpha#1','owner/beta#2','owner/gamma#3'


def emit(name, **kw):
    print(name+' '+json.dumps(kw,sort_keys=True),flush=True)


def stats(values):
    s=sorted(values)
    return dict(median_us=round(statistics.median(s)/1000,3),p95_us=round(s[(95*len(s)+99)//100-1]/1000,3),samples=len(s))


def measured(fn, n=9):
    values=[]
    for _ in range(n):
        t=time.perf_counter_ns(); result=fn(); values.append(time.perf_counter_ns()-t)
    return result,stats(values)


def transport():
    cache=r.ConditionalRead(); data=b'x'*12000; calls=Counter()
    def auth(*a): calls['authorization']+=1; return True
    def fetch(a,d,k,e):
        calls['get']+=1
        if e=='v1': calls['304']+=1; return 304,'v1',b''
        calls['body_bytes']+=len(data);return 200,'v1',data
    for _ in range(100): assert cache.get(1,A,'fixture',auth,fetch)==data
    emit('R1_CONDITIONAL',baseline_gets=100,baseline_body_bytes=100*len(data),candidate=dict(calls),fixture=True)
    # Count actual inherited call graph with an in-memory provider. No network or credentials.
    try:
        import itr, itr_recovery, itr_v2, itr_transport
    except ImportError:
        emit('R1_INHERITED_API',status='SOURCE_RUNTIME_UNAVAILABLE');return
    import io
    for size in (88,24000,24001,1048576):
        records={}; counts=Counter(); repo='owner/alpha'; issue=1
        def fake(*args,payload=None):
            endpoint=args[args.index('github.com')+1]
            if endpoint=='repos/'+repo:
                counts['privacy_get']+=1; return json.dumps(dict(private=True,visibility='private',full_name=repo))
            if '--method' in args and args[args.index('--method')+1]=='POST':
                assert endpoint==f'repos/{repo}/issues/{issue}/comments'
                counts['post']+=1; cid=len(records)+1;records[cid]=json.loads(payload)['body'];return json.dumps(dict(id=cid))
            cid=int(endpoint.rsplit('/',1)[1]); counts['comment_get']+=1
            return json.dumps(dict(issue_url=f'https://api.github.com/repos/{repo}/issues/{issue}',body=records[cid]))
        data=random.Random(size).randbytes(size)
        with tempfile.TemporaryDirectory() as d,patch.object(itr,'gh',side_effect=fake):
            root=Path(d); path=root/'data'; path.write_bytes(data)
            itr_recovery.deliver(repo,issue,path,root/'journal',screen=True)
            itr.destination(repo,issue); output=io.BytesIO()
            itr_transport.retrieve(repo,issue,len(records),output,itr_v2.read,itr.unpack,staging=root)
            assert output.getvalue()==data
        emit('R1_INHERITED_API',source_bytes=size,records=len(records),calls=dict(counts),total=sum(counts.values()),fixture=True)


def codecs():
    rng=random.Random(1701)
    mixed=bytearray(b'x'*r.CHUNK)
    for i in (0,(len(mixed)-1024)//2,len(mixed)-1024): mixed[i:i+1024]=rng.randbytes(1024)
    fixtures={'text':(b'ITR evidence and receipt verification\n'*1000)[:r.CHUNK],
              'json':b''.join(r.canonical(dict(seq=i,event='submission',route=A))+b'\n' for i in range(500))[:r.CHUNK],
              'unicode':('हिन्दी தமிழ் 日本語\n'*1000).encode()[:r.CHUNK],
              'random':rng.randbytes(r.CHUNK),'binary':bytes(range(256))*93,
              'compressed':zlib.compress(rng.randbytes(22000)),
              'small_event':r.canonical(dict(event='submitted',route=A,seq=123)), 'sample_adversary':bytes(mixed)}
    modes=['raw','zlib1','zlib3','zlib6','zlib9','sample']+(['zstd1','zstd3','zstd6'] if r.zstd else [])
    try: import itr_transport
    except ImportError: itr_transport=None
    for name,data in fixtures.items():
        base=r.pack_part(data,'zlib6')
        if itr_transport is not None: assert base==itr_transport.part_body(data,1,None,'0'*64,'compact-v1').encode()
        for mode in modes:
            body,enc=measured(lambda:r.pack_part(data,mode))
            result,dec=measured(lambda:r.unpack_part(body,len(data),r.sha(data)))
            assert result==data
            emit('R2_CODEC',fixture=name,mode=mode,source=len(data),wire=len(body),baseline=len(base),encode=enc,decode=dec)
    emit('R2_CAPABILITY',zstd_available=r.zstd is not None,zlib=zlib.ZLIB_RUNTIME_VERSION)
    if r.zstd:
        # Disjoint synthetic training/test records, no production data or negotiated dictionary wire format.
        train=[r.canonical(dict(event='status',role='recruiter',route=A,seq=i,state='submitted',code='JPC-'+str(i))) for i in range(512)]
        test=[r.canonical(dict(event='status',role='recruiter',route=A,seq=i,state='submitted',code='JPC-'+str(i))) for i in range(1000,1128)]
        dictionary=r.zstd.train_dict(train,4096); plain=packed=0
        for data in test:
            x=r.zstd.compress(data,level=3); y=r.zstd.compress(data,level=3,zstd_dict=dictionary)
            d=r.zstd.ZstdDecompressor(zstd_dict=dictionary,options={r.zstd.DecompressionParameter.window_log_max:20})
            assert d.decompress(y,max_length=len(data)+1)==data and d.eof and not d.unused_data
            plain+=len(x);packed+=len(y)
        emit('R2_DICTIONARY',training=len(train),heldout=len(test),plain_packed=plain,dict_packed=packed,dictionary_bytes=len(dictionary.dict_content),wire_overhead_excluded=True)


def scheduling():
    jobs={A:[24000]*44,B:[500]*8,C:[1500]*8}
    fifo=[(route,cost) for route,costs in jobs.items() for cost in costs]
    drr,timing=measured(lambda:list(r.schedule(jobs,24000)),100)
    def metrics(order):
        done={}; first={}; clock=0
        for route,cost in order:
            first.setdefault(route,clock);clock+=cost;done[route]=clock
        return dict(first=first,completion=done,total=clock,operations=len(order))
    assert Counter(drr)==Counter(fifo)
    emit('R3_SCHEDULER',fifo=metrics(fifo),drr=metrics(drr),compute=timing,unit='synthetic byte-cost, not latency')


def persistence():
    with tempfile.TemporaryDirectory() as d:
        root=Path(d); q=r.LabQueue(root/'db'); baseline=[]; candidate=[]; ids=[]
        for i in range(50):
            data=r.canonical(dict(seq=i,route=A,event='status'))
            path=root/('file-'+str(i)); t=time.perf_counter_ns()
            fd,name=tempfile.mkstemp(dir=root)
            with os.fdopen(fd,'wb') as f:
                f.write(r.canonical(dict(route=A,digest=r.sha(data),data=base64.b64encode(data).decode(),state='QUEUED'))); f.flush();os.fsync(f.fileno())
            os.link(name,path);os.unlink(name);fd=os.open(root,os.O_RDONLY)
            try:os.fsync(fd)
            finally:os.close(fd)
            baseline.append(time.perf_counter_ns()-t)
            t=time.perf_counter_ns();ids.append(q.add(A,data));candidate.append(time.perf_counter_ns()-t)
        for k in ids: assert q.state(k)=='QUEUED'
        q.start(ids[0]);q.close();q=r.LabQueue(root/'db');assert q.recover()==1 and q.state(ids[0])=='HELD';q.close()
        emit('R4_PERSISTENCE',json_fsync=stats(baseline),sqlite_extra=stats(candidate),sqlite=sqlite3.sqlite_version,held_after_reopen=1,fixture=True)


def synchronization():
    for name,base in [('random',random.Random(92).randbytes(512000)),('repetitive',b'x'*512000)]:
        final=base+b'new event\n'*400;delta,enc=measured(lambda:r.append_delta(A,base,final));result,dec=measured(lambda:r.apply_delta(A,base,delta,r.sha(base),r.sha(final)));assert result==final
        full=sum(len(r.pack_part(final[i:i+r.CHUNK],'zlib6')) for i in range(0,len(final),r.CHUNK))
        emit('R5_DELTA',fixture=name,base=len(base),final=len(final),delta_wire=len(delta),compact_part_bodies=full,encode=enc,decode=dec,receipt_overhead_excluded=True)


def communication():
    data=r.canonical(dict(route=A,event='status',seq=7));wire=r.frame(A,data);new=[];persistent=[]
    for _ in range(250):
        t=time.perf_counter_ns();a,b=socket.socketpair()
        with a,b:a.sendall(r.frame(A,data));assert r.read_frame(b,{A})==(A,data)
        new.append(time.perf_counter_ns()-t)
    a,b=socket.socketpair()
    with a,b:
        for _ in range(250):
            t=time.perf_counter_ns();a.sendall(r.frame(A,data));assert r.read_frame(b,{A})==(A,data);persistent.append(time.perf_counter_ns()-t)
    emit('R6_FRAME',fresh_socketpair=stats(new),persistent_socketpair=stats(persistent),payload=len(data),binary_frame=len(wire),compact_json_part=len(r.pack_part(data,'zlib6')),same_host_fixture=True,internet_measured=False)


if __name__=='__main__':
    emit('RUNTIME',python=sys.version.split()[0],platform=sys.platform)
    transport();codecs();scheduling();persistence();synchronization();communication()
    print('RELAY_RESEARCH_COMPLETE',flush=True)
