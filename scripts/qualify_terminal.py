"""Owner-Mac targeted fortified exchange; no persistent worker or historical replay."""
import hashlib
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time

# Explicit invocation from the pinned repository. No external imports.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import itr_outbox as out
import itr_live as live
import itr_guard as guard

ROUTES = {'jdx':'Hritik-Vashishth/JDX#1', 'foundry':'Hritik-Vashishth/KnowledgeFoundry#1', 'rip':'Hritik-Vashishth/RIP#2'}
HISTORY = [
    ('JDX',1,7667376814,'d1a9e2a97f61ca5e7d7dfbbc939f208078a4407100774c20968f0e5dda166b1d'),
    ('JDX',1,7656218395,'979468445fe17775ee710b95252bad846fed8175615cbc8d29d187c88f534281'),
    ('JDX',1,7655732047,'ee38fd94c6d1e11327536465c4eefdd77de197e8a0bd9748d33778a322b024d2'),
    ('KnowledgeFoundry',1,7655727777,'b3fb69876cc60461a45fa5b395cc900ea00d0ab24ef524e730f8c33ac5bfb7b8'),
    ('RIP',2,7655729934,'b17edc03d0da2f3cac238eecec925c6a0bc83dc997719a7a6b545529f7ab7320'),
]


def main(archive, workspace):
    os.umask(0o077)
    archive, workspace = Path(archive).resolve(), Path(workspace).resolve()
    root = workspace/'isolated-terminal'
    out.need(not root.exists(), 'Fresh qualification root required')
    exe = workspace/'candidate-itr'
    with exe.open('x') as f:
        f.write('#!/bin/sh\nexec '+shlex.quote(sys.executable)+' -B '+shlex.quote(str(archive))+' "$@"\n')
    exe.chmod(0o700)

    def itr(*args):
        return out.run([str(exe),*map(str,args)], timeout=180)
    gh = shutil.which('gh')
    out.need(bool(gh), 'Existing gh required')
    who=json.loads(out.run([gh,'api','--hostname','github.com','user']))
    out.need(type(who.get('id')) is int and who['id']==82317308 and who.get('login','').lower()=='hritik-vashishth','Unexpected GitHub account')
    for repo,issue,cid,sha in HISTORY:
        raw=itr('fetch','--repo','Hritik-Vashishth/'+repo,'--issue',issue,'--comment',cid)
        out.need(hashlib.sha256(raw).hexdigest()==sha,'Historical digest mismatch')
        print('HISTORICAL RECEIPT PASS',repo,cid,flush=True)
    print('HISTORICAL COMPATIBILITY PASS 5/5',flush=True)

    args=['session','--root',str(root),'enable','--executable',str(exe),'--consent']
    for route,dest in ROUTES.items():args += ['--route',route+'='+dest]
    itr(*args)
    itr('live','--root',root,'enable','--consent')
    auth=json.loads(itr('live','--root',root,'fortify','--consent'))
    cfg=out.read(root/'config.json')
    key=live.guarded_key(root,cfg,auth)
    out.need(key is not None and auth.get('fortified') is True and cfg['routes']==ROUTES,'Fortified scope mismatch')
    # Key stays local; do not print it, its digest or its file contents.
    print('ISOLATED FORTIFIED ENROLLMENT PASS',flush=True)
    while time.time() < math.ceil(auth['enabled_at'])+1: time.sleep(.1)

    release=workspace/'release-captures'
    children={}
    markers={}
    try:
        for route,dest in ROUTES.items():
            project=workspace/('fixture-'+route)
            subprocess.run(['git','init','-q',str(project)],check=True,timeout=15)
            subprocess.run(['git','-C',str(project),'remote','add','origin','https://github.com/'+dest.split('#')[0]+'.git'],check=True,timeout=15)
            marker='ITR-TERMINAL-READY:'+route
            markers[route]=(marker+'\n$literal\n').encode()
            script=project/'designated.sh'
            waiter='import pathlib,time,sys;p=pathlib.Path(sys.argv[1]);end=time.monotonic()+540\nwhile not p.exists() and time.monotonic()<end:time.sleep(.2)\nraise SystemExit(0 if p.exists() else 124)'
            script.write_text('v='+shlex.quote(marker)+'\nexport v\nf() { printf "%s\\n" "$v"; }\nf\ncat <<\'ITR_LITERAL\'\n$literal\nITR_LITERAL\n'+shlex.quote(sys.executable)+' -B -c '+shlex.quote(waiter)+' '+shlex.quote(str(release))+'\n')
            children[route]=subprocess.Popen([str(exe),'terminal','--root',str(root),'--timeout','570','--shell','/bin/zsh','--script',str(script)],cwd=project,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+20
        sessions={}
        while time.monotonic()<deadline:
            for p in (root/'sessions').glob('*/state.json'):
                try:
                    state=out.read(p)
                    route=state['route']
                    if route in markers and state.get('status')=='RUNNING' and state.get('child_pid') and (p.parent/'capture.log').read_bytes()==markers[route]:
                        sessions[route]=state['session']
                except (OSError,ValueError,KeyError):continue
            if len(sessions)==3:break
            if any(p.poll() is not None for p in children.values()):raise ValueError('Synthetic capture exited before readiness')
            time.sleep(.1)
        out.need(len(sessions)==3 and len(set(sessions.values()))==3,'Three distinct running sessions not established')
        print('NATIVE SHELL STATE AND MULTILINE MARKERS PASS 3/3',flush=True)

        # Fetch/process only the exact fresh request IDs created for this test.
        # Do not poll all comments or start a worker on the live repositories.
        for route,dest in ROUTES.items():
            repo,issue=out.check_private(cfg,dest)
            body='ITR/REQUEST 2\nsnapshot '+sessions[route]
            endpoint='repos/'+repo+'/issues/'+issue+'/comments'
            posted=json.loads(out.run([gh,'api','--hostname','github.com',endpoint,'--method','POST','-f','body='+body],timeout=45))
            cid=posted['id']
            c=json.loads(out.run([gh,'api','--hostname','github.com','repos/'+repo+'/issues/comments/'+str(cid)],timeout=45))
            out.need(c.get('id')==cid and c.get('body')==body and live.valid(c,auth,dest,time.time()),'Actual request admission failed')
            out.need(children[route].poll() is None,'Capture ended before snapshot')
            key=live.guarded_key(root,cfg,auth)
            job=live.handle(root,cfg,dest,c,guard_key=key)
            out.need(live.handle(root,cfg,dest,c,guard_key=key)==job,'Response replay identity mismatch')
            path=root/(job+'.json')
            with out.lock(root,'worker.lock'):
                status=out.process(root,cfg,path)
            out.need(status=='VERIFIED','Snapshot delivery unconfirmed; do not retry')
            record=out.read(path)
            receipt=record['receipt']
            raw=itr('fetch','--repo',repo,'--issue',issue,'--comment',receipt)
            response=json.loads(raw)
            out.need(hashlib.sha256(raw).hexdigest()==record['sha256'],'Snapshot digest mismatch')
            out.need(response['request']==cid and response['session']==sessions[route] and response['destination']==dest and response['status']=='SNAPSHOT' and response['capture_status']=='RUNNING' and response['exit'] is None,'Snapshot binding mismatch')
            out.need(response['tail'].encode()==markers[route] and response['observed_bytes']==len(markers[route]) and response['prefix_sha256']==hashlib.sha256(markers[route]).hexdigest() and response['tail_truncated'] is False,'Synthetic marker mismatch')
            print('FORTIFIED_EXCHANGE '+json.dumps(dict(project=route,request=cid,session=sessions[route],receipt=receipt,sha256=record['sha256'],observed_bytes=response['observed_bytes'],prefix_sha256=response['prefix_sha256'],destination=dest,observed_at=response['observed_at']),sort_keys=True),flush=True)
        print('TARGETED FORTIFIED REMOTE EXCHANGE PASS 3/3',flush=True)
    finally:
        release.touch(exist_ok=True)
        for p in children.values():
            try:p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.terminate()
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        itr('live','--root',root,'disable')
        print('ISOLATED LIVE ENROLLMENT DISABLED',flush=True)
    out.need(all(p.returncode==0 for p in children.values()),'Synthetic capture completion failed')
    print('NATIVE CAPTURE COMPLETION PASS 3/3',flush=True)
    print('PRODUCTION SERVICES NOT MODIFIED BY THIS HARNESS',flush=True)


if __name__=='__main__':
    main(*sys.argv[1:])
