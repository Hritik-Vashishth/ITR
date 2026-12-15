"""Fresh R1 qualification; full legacy CLI and actual zsh require their availability."""
import base64, contextlib, hashlib, hmac, json, os, pathlib, shutil, sqlite3, ssl, subprocess, sys, tempfile, unittest, zipfile
from build_closure import build, PINS
ROOT=pathlib.Path(__file__).resolve().parent

def emit(k,v): print(k,json.dumps(v,sort_keys=True),flush=True)
def certs(p):
    exe=shutil.which('openssl')
    if not exe: raise RuntimeError('openssl unavailable')
    conf=p/'conf'; conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n')
    subprocess.run([exe,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(conf),'-keyout',str(p/'tls.key'),'-out',str(p/'tls.crt')],capture_output=True,check=True,timeout=20)
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); server.load_cert_chain(p/'tls.crt',p/'tls.key'); client=ssl.create_default_context(cafile=str(p/'tls.crt')); return server,client

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.p=pathlib.Path(self.tmp.name)
        self.full=all((ROOT/n).is_file() for n in PINS)
        self.a=build(self.p/'a.pyz',not self.full); sys.path.insert(0,str(self.a)); self.addCleanup(sys.path.remove,str(self.a))
    def command(self,*args,check=True): return subprocess.run([sys.executable,'-B',str(self.a),*map(str,args)],capture_output=True,text=True,check=check,timeout=15)
    def test_package(self):
        b=build(self.p/'b.pyz',not self.full); a=self.a.read_bytes(); self.assertEqual(a,b.read_bytes())
        with zipfile.ZipFile(self.a) as z:
            m=json.loads(z.read('MANIFEST.json')); self.assertEqual(set(z.namelist()),set(m)|{'MANIFEST.json'}); self.assertFalse(any(x.startswith('test_') for x in z.namelist()))
            for n,h in m.items(): self.assertEqual(hashlib.sha256(z.read(n)).hexdigest(),h)
            self.assertEqual(z.read('closure-prompt.zsh'),(ROOT/'closure-prompt.zsh').read_bytes())
        self.assertIn('Operational Closure R1',self.command('version').stdout)
        emit('PACKAGE_R1',dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),members=len(m)+1,full=self.full))
    def test_scope(self):
        from itr_closure import open_scope,scope_state,send_scope,digest
        parent=self.p/'scopes'; root=open_scope(parent,'fixture/private',1); f=self.p/'reviewed'; f.write_bytes(b'one'); h=digest(f.read_bytes()); seen=[]
        def dispatch(r,repo,issue,data,expected):
            self.assertEqual((repo,issue,data,expected),('fixture/private',1,b'one',h))
            with contextlib.closing(sqlite3.connect(r/'scope.db')) as d: self.assertEqual(d.execute('SELECT state FROM sends WHERE digest=?',(h,)).fetchone(),('INTENT',))
            seen.append(expected); return (123,expected)
        self.assertTrue(scope_state(root)['active']); self.assertEqual(send_scope(root,f,h,dispatch),'ACKED'); self.assertEqual(send_scope(root,f,h,dispatch),'ALREADY_ACKED'); self.assertEqual(len(seen),1)
        with self.assertRaises(ValueError): send_scope(root,f,'0'*64,dispatch)
        f.write_bytes(b'two'); h2=digest(f.read_bytes()); attempts=[]
        def uncertain(*a): attempts.append(a[-1]); raise OSError('fixture lost response')
        with self.assertRaises(OSError): send_scope(root,f,h2,uncertain)
        self.assertEqual(send_scope(root,f,h2,uncertain),'HELD_UNKNOWN'); self.assertEqual(len(attempts),1)
        self.assertFalse(scope_state(root,True)['active']); self.assertEqual(send_scope(root,f,h2,uncertain),'DENY'); self.assertEqual(len(attempts),1)
        other=open_scope(parent,'fixture/other',2); self.assertEqual(scope_state(other)['repo'],'fixture/other'); self.assertFalse(scope_state(root)['active'])
        emit('SCOPE_R1',dict(acknowledged=1,duplicate_held=1,unknown_held=1,revoked_denied=1,invalid_review_held=1,distinct_scopes=2,dispatches=2,remote=False,adapter='injected callback'))
    def test_socket(self):
        from itr_closure import SocketRelay,PROJECTS,ROUTES,digest,wire,db,encode
        r=SocketRelay(self.p/'store',certs(self.p)); counts={}; census=[]
        for i in range(1000):
            project=PROJECTS[i%4]; route=ROUTES[(i//4)%2]; data=wire([project,i])+bytes([i%256])*(i%127)
            self.assertEqual(r.transfer(project,route,i,data,authorized=True),'ACKED'); counts[project+'/'+route]=counts.get(project+'/'+route,0)+1
        self.assertEqual((r.posts,r.reads),(1000,1000)); self.assertEqual(set(counts.values()),{125})
        for route in ROUTES:
            alt=ROUTES[1-ROUTES.index(route)]
            for j,(fault,want) in enumerate((('before','HELD_UNKNOWN'),('after','ACKED'),('conflict','HELD_CONFLICT'))):
                i=2000+ROUTES.index(route)*3+j; data=wire([route,fault]); got=r.transfer('JDX',route,i,data,authorized=True,fault=fault); self.assertEqual(got,want)
                again=r.transfer('JDX',alt,i,data,authorized=True); self.assertEqual(again,'ALREADY_ACKED' if want=='ACKED' else want); census.append([route,fault,got,again])
        self.assertEqual(r.transfer('JDX','tls',0,wire(['JDX',0]),authorized=True),'ALREADY_ACKED'); self.assertEqual(r.transfer('JDX','tls',0,b'changed',authorized=True),'HELD_CONFLICT'); self.assertEqual(r.transfer('JDX','unix',9000,b'x',authorized=False),'DENY')
        for route in ROUTES:
            data=b'forged'; rid=wire(['JDX',route]); frame=encode(data,rid); key=hmac.digest(r.key,rid,'sha256'); q=dict(project='JDX',route=route,serial=9999,digest=digest(data),op='POST',frame=base64.b64encode(frame).decode(),tag=hmac.digest(key,frame,'sha256').hex())
            self.assertIsNone(r.exchange('JDX',route,q,wrong_key=True)); self.assertIsNone(r.exchange('JDX',route,dict(q,route='other'))); self.assertIsNone(r.exchange('JDX',route,dict(q,tag='00'*32)))
        with contextlib.closing(db(r.root/'sender.db')) as a, contextlib.closing(db(r.root/'receiver.db')) as b:
            states=dict(a.execute('SELECT state,count(*) FROM records GROUP BY state')); effects=b.execute('SELECT count(*) FROM records').fetchone()[0]
            self.assertEqual(states,{'ACKED':1002,'INTENT':4}); self.assertEqual(effects,1004); self.assertEqual(a.execute('PRAGMA integrity_check').fetchone()[0],'ok'); self.assertEqual(b.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        self.assertEqual(r.posts,1006); self.assertEqual(r.reads,1013); self.assertEqual(r.errors,['ValueError']*6)
        emit('SOCKET_R1',dict(counts=counts,posts=r.posts,reads=r.reads,cases=census,states=states,effects=effects,errors=r.errors,forged_held=6,remote=False))
    def test_endurance(self):
        from itr_closure import socket_endurance
        ctx=certs(self.p); a=socket_endurance(self.p/'soak',ctx,1,8); b=socket_endurance(self.p/'soak',ctx,1,8)
        self.assertEqual((a['new_posts'],b['new_posts']),(8,0)); self.assertEqual((a['readbacks'],b['readbacks']),(8,8)); self.assertFalse(a['fresh_24h']); self.assertFalse(b['fresh_24h']); emit('ENDURANCE_R1',dict(initial=a,reopen=b))
    def test_full_legacy(self):
        if not self.full: self.skipTest('full pinned checkout unavailable')
        f=self.p/'data'; f.write_bytes(b'closure\x00\xff'); out=self.p/'copy'; pack=self.command('legacy','pack',f).stdout; env=self.p/'envelope'; env.write_text(pack); self.assertIn('VERIFIED SHA256',self.command('legacy','verify',env).stdout)
        self.command('legacy','relay','--source','file:'+str(f),'--destination','file:'+str(out),'--directory',str(self.p/'journal'),'--expected-sha256',hashlib.sha256(f.read_bytes()).hexdigest()); self.assertEqual(out.read_bytes(),f.read_bytes())
        emit('LEGACY_R1',dict(pack_verify=True,file_relay=True,remote=False))
    def test_shell(self):
        zsh=shutil.which('zsh')
        if not zsh: self.skipTest('zsh unavailable')
        script='''PROMPT='%n@%m %~ %# '; old=$PROMPT; source "$1" "$2" "$3" || exit 10
itr-send /none abc && exit 11
itr-on fixture/private 1 || exit 12
scope=$ITR_CLOSURE_SCOPE; [[ "$PROMPT" == '%F{green}{ITR:ON}%f'"$old" ]] || exit 13
itr-on fixture/private 1 || exit 14; [[ "$scope" == "$ITR_CLOSURE_SCOPE" ]] || exit 15
itr-on fixture/other 2 && exit 16
itr-status || exit 17; print -P -- "$PROMPT"; itr-off || exit 18
[[ "$PROMPT" == "$old" ]] || exit 19; print -P -- "$PROMPT"; itr-send /none abc && exit 20
command python3 -B "$2" status "$scope" || exit 21
itr-on fixture/private 1 || exit 22; scope=$ITR_CLOSURE_SCOPE; PROMPT=changed; itr-off && exit 23; [[ "$PROMPT" == changed ]] || exit 24
command python3 -B "$2" status "$scope" || exit 25
'''
        r=subprocess.run([zsh,'-f','-c',script,'fixture',str(ROOT/'closure-prompt.zsh'),str(self.a),str(self.p/'scopes')],capture_output=True,text=True,check=True,timeout=20)
        self.assertEqual(r.stdout.count('"active": false'),2); self.assertIn('{ITR:ON}',r.stdout); emit('SHELL_R1',dict(output=r.stdout,restored=True,scope_revoked=True))

if __name__=='__main__': unittest.main(verbosity=2)
