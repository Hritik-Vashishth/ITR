"""Fresh R2 tests, no external requests, no historical suite replay."""
import contextlib, hashlib, http.client, http.server, io, json, os, pathlib, shutil, sqlite3, ssl, subprocess, sys, tempfile, threading, time, unittest, zipfile
from build_finalization import build, PINS, replace_isolated
from itr_finalization import Native,Held,open_lease,state,lease_status,native_send,HOST,LIMIT
from itr_ascension import private
from build_closure import build as old_build
ROOT=pathlib.Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
def emit(k,v): print(k,json.dumps(v,sort_keys=True),flush=True)

class Fixture:
    def __init__(self,p):
        self.posts=0; self.rows={}; self.mode='normal'; self.gets=0; self.auth_fail=0
        fixture=self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def reply(self,status,obj):
                data=json.dumps(obj).encode(); self.send_response(status); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
            def do_GET(self):
                fixture.gets+=1
                if self.headers.get('Authorization')!='Bearer fixture-token': fixture.auth_fail+=1; self.reply(401,{}); return
                if fixture.mode in ('redirect','rate','server','oversize','malformed'):
                    mode=fixture.mode
                    if mode=='oversize': self.reply(200,'x'*(LIMIT+1))
                    elif mode=='malformed': self.send_response(200); self.end_headers(); self.wfile.write(b'{')
                    else: self.reply({'redirect':302,'rate':429,'server':503}[mode],{})
                    return
                if self.path=='/repos/fixture/private': self.reply(200,dict(private=fixture.mode!='public',visibility='private',full_name='Fixture/Private')); return
                row=fixture.rows.get(int(self.path.rsplit('/',1)[1])); self.reply(200,row) if row else self.reply(404,{})
            def do_POST(self):
                if self.headers.get('Authorization')!='Bearer fixture-token': fixture.auth_fail+=1; self.reply(401,{}); return
                fixture.posts+=1; body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))['body']
                if fixture.mode=='before': return
                cid=100+fixture.posts; row=dict(id=cid,body=body,issue_url='https://'+HOST+'/repos/Fixture/Private/issues/1'); fixture.rows[cid]=row
                if fixture.mode=='after': return
                if fixture.mode=='wrong_issue': row=dict(row,issue_url='https://'+HOST+'/repos/fixture/private/issues/2')
                self.reply(201,row)
        conf=p/'conf'; conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n')
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(p/'key'),'-out',str(p/'crt')],capture_output=True,check=True,timeout=20)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/'crt',p/'key'); self.ctx=ssl.create_default_context(cafile=str(p/'crt'))
        self.server=http.server.HTTPServer(('127.0.0.1',0),Handler); self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True); self.thread=threading.Thread(target=self.server.serve_forever); self.thread.start()
    def client(self,token='fixture-token'): return Native(token,lambda:http.client.HTTPSConnection('localhost',self.server.server_port,context=self.ctx,timeout=3))
    def close(self): self.server.shutdown(); self.server.server_close(); self.thread.join(5)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.p=pathlib.Path(self.tmp.name)
    def test_lease(self):
        parent=self.p/'leases'; rows=[]
        for label,w,m,live,close,want in [('active',101,201,True,False,True),('expiry-wall',110,201,True,False,False),('expiry-mono',101,210,True,False,False),('rollback-wall',99,201,True,False,False),('rollback-mono',101,199,True,False,False),('orphan',101,201,False,False,False),('revoked',101,201,True,True,False)]:
            root=open_lease(parent,'fixture/private',1,10,42,lambda:100,lambda:200)
            got=state(root,close,lambda:w,lambda:m,lambda _:live)['active']; self.assertEqual(got,want)
            again=state(root,False,lambda:101,lambda:201,lambda _:True)['active']; self.assertEqual(again,want); rows.append([label,got,again])
        proc=subprocess.Popen([sys.executable,'-c','import time;time.sleep(20)'])
        try:
            root=open_lease(parent,'fixture/private',1,owner=proc.pid); self.assertTrue(lease_status(root)['active'])
        finally:
            proc.terminate(); proc.wait(timeout=5)
        self.assertFalse(lease_status(root)['active'])
        root=open_lease(parent,'fixture/private',1,ttl=1,owner=os.getpid()); time.sleep(1.05); self.assertFalse(lease_status(root)['active'])
        emit('LEASE_R2',dict(rows=rows,actual_owner_exit=True,actual_expiry=True,pid_identity='liveness only',ttl_max=900))
    def test_native(self):
        f=Fixture(self.p); self.addCleanup(f.close); parent=self.p/'leases'; root=open_lease(parent,'fixture/private',1,owner=os.getpid()); path=self.p/'reviewed'; rows=[]
        def send(data,mode='normal',known=None,scope=root):
            path.write_bytes(data); f.mode=mode; return native_send(scope,path,sha(data),f.client(),known)
        self.assertEqual(send(b'first')[0],'ACKED'); self.assertEqual(f.posts,2); self.assertEqual(send(b'first')[0],'ACKED'); self.assertEqual(f.posts,2); rows.append('normal-repeat')
        for mode,data in [('before',b'before'),('after',b'after'),('wrong_issue',b'wrong')]:
            with self.assertRaises(Held): send(data,mode)
            n=f.posts; other=open_lease(parent,'fixture/private',1,owner=os.getpid())
            with self.assertRaises(Held): send(data,scope=other)
            self.assertEqual(f.posts,n); rows.append(mode+'-held-across-scope')
            if mode=='after':
                cid=100+n
                with self.assertRaises(Held): send(data,known=(0,101)) # wrong existing body
                self.assertEqual(f.posts,n)
                rows.append('wrong-known-id-held')
                with self.assertRaises(Held): send(data,known=(0,cid)) # part recovered; no receipt write in reconciliation mode
                self.assertEqual(f.posts,n); self.assertEqual(send(data)[0],'ACKED'); self.assertEqual(f.posts,n+1); rows.append('known-id-readonly-then-explicit-resume')
        n=f.posts
        with self.assertRaises(Held): send(b'public','public')
        self.assertEqual(f.posts,n); rows.append('public-held')
        f.mode='normal'; path.write_bytes(b'not reviewed'); c=f.client()
        with self.assertRaises(ValueError): native_send(root,path,'0'*64,c)
        self.assertEqual(c.requests,0); rows.append('review-digest-held')
        path.write_bytes(('ghp_'+'x'*40).encode()); c=f.client()
        with self.assertRaises(Held): native_send(root,path,sha(path.read_bytes()),c)
        self.assertEqual(c.requests,0); rows.append('screen-held')
        lease_status(root,True); self.assertEqual(send(b'closed'),('DENY',None)); self.assertEqual(f.posts,n); rows.append('revoked-denied')
        for mode in ('redirect','rate','server','oversize','malformed'):
            f.mode=mode; c=f.client()
            with self.assertRaises(Held): c.verify_repo('fixture/private')
            self.assertEqual(c.requests,1); rows.append(mode+'-held')
        f.mode='normal'
        with self.assertRaises(Held): f.client('wrong-token').verify_repo('fixture/private')
        rows.append('auth-held'); self.assertEqual(f.auth_fail,1)
        self.assertEqual(f.posts,6); emit('NATIVE_R2',dict(rows=rows,posts=f.posts,stored=len(f.rows),gets=f.gets,auth_fail=f.auth_fail,wan=False))
    def test_package(self):
        full=all((ROOT/n).is_file() for n in PINS); a=build(self.p/'a.pyz',not full); b=build(self.p/'b.pyz',not full); self.assertEqual(a.read_bytes(),b.read_bytes())
        with zipfile.ZipFile(a) as z:
            m=json.loads(z.read('MANIFEST.json')); self.assertEqual(set(z.namelist()),set(m)|{'MANIFEST.json'}); self.assertFalse(any(n.startswith('test_') for n in m))
            for n,h in m.items(): self.assertEqual(sha(z.read(n)),h)
        r=subprocess.run([sys.executable,'-B',str(a),'version'],capture_output=True,text=True,check=True,timeout=15); self.assertIn('Targeted Finalization R2',r.stdout)
        env=dict(os.environ); env.pop('GH_TOKEN',None)
        def cmd(*args): return subprocess.run([sys.executable,'-B',str(a),*map(str,args)],capture_output=True,text=True,timeout=15,env=env)
        root=pathlib.Path(cmd('lease-open',self.p/'cli','fixture/private',1,os.getpid()).stdout.strip()); self.assertTrue(root.is_dir())
        self.assertTrue(json.loads(cmd('lease-status',root).stdout)['active']); self.assertFalse(json.loads(cmd('lease-close',root).stdout)['active'])
        held=cmd('native-read','fixture/private',1,1,'0'*64); self.assertEqual(held.returncode,3); self.assertIn('NATIVE_WAN_HELD',held.stdout)
        emit('PACKAGE_R2',dict(full=full,bytes=a.stat().st_size,sha256=sha(a.read_bytes()),members=len(m)+1,packaged_lease=True,missing_token_held=True))
    def test_distribution(self):
        full=all((ROOT/n).is_file() for n in PINS); a=old_build(self.p/'old.pyz',not full); b=build(self.p/'new.pyz',not full)
        ha,hb=sha(a.read_bytes()),sha(b.read_bytes()); root=self.p/'isolated'
        target=replace_isolated(root,a,ha,None); self.assertEqual(sha(target.read_bytes()),ha)
        with self.assertRaises(ValueError): replace_isolated(root,b,hb,None)
        with self.assertRaises(ValueError): replace_isolated(root,b,'0'*64,ha)
        self.assertEqual(sha(target.read_bytes()),ha)
        replace_isolated(root,b,hb,ha); self.assertEqual(sha(target.read_bytes()),hb)
        r=subprocess.run([sys.executable,'-B',str(target),'version'],capture_output=True,text=True,check=True,timeout=15); self.assertIn('Targeted Finalization R2',r.stdout)
        replace_isolated(root,a,ha,hb); self.assertEqual(sha(target.read_bytes()),ha)
        target.unlink(); target.symlink_to(a)
        with self.assertRaises(ValueError): replace_isolated(root,b,hb,ha)
        self.assertEqual(sha(a.read_bytes()),ha)
        emit('DISTRIBUTION_R2',dict(install=True,update=True,rollback=True,stale_pin_held=True,bad_digest_held=True,symlink_held=True,scope='temporary directory only',full=full))
    def test_shell(self):
        zsh=shutil.which('zsh')
        if not zsh: self.skipTest('zsh unavailable')
        full=all((ROOT/n).is_file() for n in PINS); a=build(self.p/'a.pyz',not full)
        script='''PROMPT='%n@%m %~ %# '; old=$PROMPT; source "$1" "$2" "$3" || exit 10
itr-on fixture/private 1 || exit 11; first=$ITR_R2_SCOPE; print -r -- "$first" > "$4"
[[ "$PROMPT" == '%F{green}{ITR:ON}%f'"$old" ]] || exit 12
itr-on fixture/private 1 || exit 13; [[ "$first" == "$ITR_R2_SCOPE" ]] || exit 14
itr-on fixture/other 2 && exit 15
print -P -- "$PROMPT"; ITR_R2_START=0; _itr_r2_tick; [[ "$PROMPT" == "$old" && -z "$ITR_R2_SCOPE" ]] || exit 16
itr-on fixture/private 1 || exit 17; print -r -- "$ITR_R2_SCOPE" >> "$4"
PROMPT=changed; itr-off && exit 18; [[ "$PROMPT" == changed ]] || exit 19
PROMPT=$old; itr-on fixture/private 1 || exit 20; print -r -- "$ITR_R2_SCOPE" >> "$4"
exit 0
'''
        paths=self.p/'paths'; r=subprocess.run([zsh,'-f','-c',script,'fixture',str(ROOT/'finalization-prompt.zsh'),str(a),str(self.p/'leases'),str(paths)],capture_output=True,text=True,check=True,timeout=20)
        self.assertIn('{ITR:ON}',r.stdout)
        leases=paths.read_text().splitlines(); self.assertEqual(len(leases),3)
        for line in leases:
            with contextlib.closing(sqlite3.connect(pathlib.Path(line)/'lease.db')) as d: self.assertEqual(d.execute('SELECT active FROM lease').fetchone(),(0,))
        emit('SHELL_R2',dict(output=r.stdout,expiry_restored=True,changed_prompt_preserved=True,normal_exit_durable_revocation=True))

if __name__=='__main__': unittest.main(verbosity=2)
