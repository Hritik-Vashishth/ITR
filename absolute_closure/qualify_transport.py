"""Fresh paired measurements of the changed native runtime, not wrapper emulation."""
import argparse, hashlib, io, pathlib, signal, ssl, sys, time
p=argparse.ArgumentParser();p.add_argument('package',type=pathlib.Path);p.add_argument('--detail',type=pathlib.Path,required=True);p.add_argument('--wan',action='store_true');a=p.parse_args()
sys.path.insert(0,str(a.package.resolve()))
import itr_finalization as runtime, itr_transport as transport
import test_remaining_acceptance as prior
import os
assert str(a.package.resolve()) in runtime.__file__
def read_one(runtime,transport,token,make,reuse,work):
    stage,cid,expected,size=work;connections=[]
    def new():
        c=make();connections.append(c);return c
    start=time.monotonic_ns();old=signal.signal(signal.SIGALRM,prior.alarm);signal.setitimer(signal.ITIMER_REAL,20)
    try:
        with runtime.Native(token,connection=new,reuse_reads=reuse) as client:
            client.verify_repo(prior.REPO);out=io.BytesIO()
            transport.retrieve(prior.REPO,prior.ISSUE,cid,out,client.comment,lambda _:None,receipt_check=lambda r:prior.check(r.get('sha256')==expected and r.get('transfer')==transport.identity(prior.REPO,prior.ISSUE,expected),'receipt pin/route'))
            raw=out.getvalue();prior.check((len(raw),prior.sha(raw))==(size,expected),'exact response')
            prior.check(client.requests==3,'three known receipt GETs')
            return dict(ns=time.monotonic_ns()-start,requests=client.requests,connects=sum(q.connects for q in connections),bytes=len(raw),sha256=prior.sha(raw))
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)
prior.read_one=read_one
original_emit=prior.emit
def emit(label,obj):
    if label=='G05' and 'runtime_changed' in obj:
        obj=dict(obj,runtime_changed=True)
    original_emit(label,obj)
prior.emit=emit
with a.detail.open('x') as detail:
    with prior.local_fixture(transport) as (work,make):
        local=prior.pairs(runtime,transport,'fixture-token',make,work,detail,'changed runtime verified TLS')
    wan=False
    if a.wan and os.environ.get('GH_TOKEN'):
        wan=prior.pairs(runtime,transport,os.environ['GH_TOKEN'],lambda:prior.CountConnection('api.github.com',timeout=4,context=ssl.create_default_context()),prior.WAN_WORK,detail,'changed runtime authorized private GitHub GET')
    else: prior.emit('WAN',dict(status='HELD',reason='no authorized WAN in this executor'))
prior.emit('DELTA',dict(package_sha256=hashlib.sha256(a.package.read_bytes()).hexdigest(),raw_sha256=hashlib.sha256(a.detail.read_bytes()).hexdigest(),local_complete=local,wan_complete=wan,production_admission=False,changed_runtime=True))
raise SystemExit(0 if local and (not a.wan or wan) else 2)
