"""Fresh packaging qualification; actual zsh and legacy tests only when available."""
import base64, hashlib, hmac, io, json, os, pathlib, shutil, subprocess, sys, tempfile, unittest, zipfile
from build_ascension import build, blob

ROOT=pathlib.Path(__file__).resolve().parent

def emit(k,v): print(k,json.dumps(v,sort_keys=True),flush=True)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.p=pathlib.Path(self.tmp.name)
        self.a=build(self.p/'a.pyz'); self.b=build(self.p/'b.pyz')
        sys.path.insert(0,str(self.a)); self.addCleanup(sys.path.remove,str(self.a))
    def test_package(self):
        a=self.a.read_bytes(); self.assertEqual(a,self.b.read_bytes())
        with zipfile.ZipFile(self.a) as z:
            m=json.loads(z.read('MANIFEST.json')); self.assertEqual(set(z.namelist()),set(m)|{'MANIFEST.json'})
            for k,h in m.items(): self.assertEqual(hashlib.sha256(z.read(k)).hexdigest(),h)
            self.assertFalse(any('test_' in k for k in z.namelist()))
        r=subprocess.run([sys.executable,'-B',str(self.a),'version'],check=True,capture_output=True,text=True,timeout=10)
        self.assertIn('local only',r.stdout)
        f=self.p/'reviewed'; f.write_bytes(b'candidate')
        cmd=[sys.executable,'-B',str(self.a),'relay',str(self.p/'cli'),'JDX','local-a','1',str(f)]
        self.assertNotEqual(subprocess.run(cmd,capture_output=True,timeout=10).returncode,0)
        self.assertEqual(subprocess.run(cmd+['--reviewed'],capture_output=True,text=True,timeout=10,check=True).stdout.strip(),'ACKED')
        self.assertEqual(subprocess.run(cmd+['--reviewed'],capture_output=True,text=True,timeout=10,check=True).stdout.strip(),'ALREADY_ACKED')
        emit('PACKAGE_VI',dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),members=len(m)+1,reproducible=True))
    def test_runtime(self):
        from itr_ascension import Relay,PROJECTS,ROUTES,admit
        from ascension_codec import encode
        root=self.p/'relay'; r=Relay(root)
        key=b'fixture'; route=b'route'; frame=encode(b'evidence',route); tag=hmac.digest(key,frame,'sha256'); self.assertEqual(admit(frame,tag,key,route),b'evidence')
        for f,t,k,d in [(frame,b'bad',key,route),(frame,tag,b'other',route),(frame,tag,key,b'wrong'),(frame+b'x',tag,key,route)]:
            with self.assertRaises(ValueError): admit(f,t,k,d)
        for i in range(1000):
            p=PROJECTS[i%4]; route=ROUTES[(i//4)%2]; data=bytes([i%256])*((i%127)+1)
            self.assertEqual(r.transfer(p,route,i,data,authorized=True),'ACKED')
        self.assertEqual((r.posts,r.reads),(1000,1000))
        r=Relay(root); controls=[]
        for p,route,i,data,auth,fault,want in [('JDX','local-b',0,b'\0',True,None,'ALREADY_ACKED'),('JDX','local-a',0,b'changed',True,None,'HELD_CONFLICT'),('JDX','local-a',2000,b'x',False,None,'DENY'),('JDX','local-a',2001,b'x',True,'before','HELD_UNKNOWN'),('JDX','local-a',2002,b'x',True,'after','ACKED'),('JDX','local-a',2003,b'x',True,'conflict','HELD_CONFLICT'),('JDX','local-b',2001,b'x',True,None,'HELD_UNKNOWN'),('JDX','local-b',2002,b'x',True,None,'ALREADY_ACKED'),('JDX','local-b',2003,b'x',True,None,'HELD_CONFLICT')]:
            got=r.transfer(p,route,i,data,authorized=auth,fault=fault); self.assertEqual(got,want); controls.append(got)
        self.assertEqual(r.posts,3); emit('RUNTIME_VI',dict(normal=1000,controls=controls,new_posts=3,readbacks=r.reads,authentication_rejections=4,scope='local SQLite effects; no network'))
    def test_endurance(self):
        from itr_ascension import endurance
        root=self.p/'soak'; a=endurance(root,1,8); b=endurance(root,1,8)
        self.assertEqual((a['posts'],b['posts']),(8,0)); self.assertFalse(a['continuous_24h']); self.assertFalse(b['continuous_24h']); emit('ENDURANCE_VI',dict(first=a,reopened=b))
    def test_shell(self):
        zsh=shutil.which('zsh')
        if zsh is None: self.skipTest('zsh unavailable; actual prompt rendering held')
        script='''PROMPT='%n@%m %~ %# '; old=$PROMPT; source "$1" "$2" || exit 10
itr-local && exit 22
itr-on || exit 11; [[ "$PROMPT" == '%F{green}{ITR:ON}%f'"$old" ]] || exit 12
itr-on || exit 13; [[ "$PROMPT" == '%F{green}{ITR:ON}%f'"$old" ]] || exit 14
print -P -- "$PROMPT"; itr-off || exit 15; [[ "$PROMPT" == "$old" ]] || exit 16
itr-off || exit 17; [[ "$PROMPT" == "$old" ]] || exit 18
print -P -- "$PROMPT"; itr-on || exit 19; PROMPT='changed'; itr-off && exit 20; [[ "$PROMPT" == changed ]] || exit 21
'''
        r=subprocess.run([zsh,'-f','-c',script,'fixture',str(ROOT/'ascension-prompt.zsh'),str(self.a)],capture_output=True,text=True,timeout=10,check=True); self.assertIn('{ITR:ON}',r.stdout); emit('SHELL_VI',dict(output=r.stdout,restoration=True,network=False))
    def test_legacy(self):
        self.assertEqual(blob((ROOT/'itr_transport.py').read_bytes()),'d92c5b2bbb3f6d7c4d0b9e58d006b9064238c8ec')
        import itr_transport as t
        source=(ROOT/'legacy_v1_functions.txt').read_text()
        origin='pinned-extracted-functions'
        if (ROOT/'itr.py').exists():
            raw=(ROOT/'itr.py').read_bytes(); self.assertEqual(blob(raw),'4f34912060f03277e3ecf359fe55069fcb850f3d')
            full=raw.decode(); self.assertEqual(source,full[full.index('def digest('):full.index('def destination(')]); origin='pinned-full-source-extraction'
        ns={'hashlib':hashlib,'base64':base64}; exec(compile(source,'legacy-v1','exec'),ns)
        envelope,unpack=ns['envelope'],ns['unpack']
        cases=[b'hello\x00\xff',b'x'*48001,bytes(range(256))*100]; rows=[]
        for data in cases:
            out=io.BytesIO(); t.retrieve('fixture/repo',1,1,out,lambda *a:envelope(data),unpack); self.assertEqual(out.getvalue(),data)
            for policy in t.POLICIES:
                store={}; route=t.identity('fixture/repo',1,t.sha(data))
                def put(body,index): store[index+1]=body; return index+1
                cid,h=t.send('fixture/repo',1,io.BytesIO(data),put,route,policy); out=io.BytesIO(); t.retrieve('fixture/repo',1,cid,out,lambda r,i,c:store[c],unpack); self.assertEqual(out.getvalue(),data); self.assertEqual(h,t.sha(data));
                with self.assertRaises(ValueError): t.retrieve('fixture/other',1,cid,io.BytesIO(),lambda r,i,c:store[c],unpack)
                rows.append([len(data),policy,cid-1,h])
        emit('LEGACY_VI',dict(v1=3,v2=6,wrong_route_rejections=6,rows=rows,network=False,v1_origin=origin))

if __name__=='__main__': unittest.main(verbosity=2)
