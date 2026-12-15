"""Build pinned complete ITR plus scoped closure; core-only is an explicit test artifact."""
import argparse, hashlib, json, pathlib, tempfile, zipfile
from build_ascension import build as base_build, blob
ROOT=pathlib.Path(__file__).resolve().parent
PINS={
'itr.py':'4f34912060f03277e3ecf359fe55069fcb850f3d',
'itr_activate.py':'f3ed6b906b19c004ce67c2764c2af1d19e14ca22',
'itr_adapters.py':'9f7d565986cf89873bc4fea712813696c1fe8a0f',
'itr_claim.py':'93b8192fa92f8d228e417592892592a4de89ff42',
'itr_continuity.py':'d09ebc1d789c3f363475ce6703abca0a4324c882',
'itr_guard.py':'fd008a81d6e5188613e877edf69d415df83ea384',
'itr_live.py':'293306fe28651cd8d1bda656bb819a63b16f2f4a',
'itr_outbox.py':'064bb9462a73ce76cfe3241a6d3e0aa41b252178',
'itr_platform.py':'72f3eac028313deeea17a9ebe3f759c25bdf6b8e',
'itr_recovery.py':'63cb987c4f44fbc7bda87e914a1e2408f48535f6',
'itr_security.py':'1bd9ab3132fd7155696cea4aeef234c176de2d93',
'itr_session.py':'8babc6f45aaaa5dba54129ab5be656ad9e897b33',
'itr_terminal.py':'78cf7f913716593397f532b335e9253032fab738',
'itr_terminal_cli.py':'9f1fc2bda511ac89b8a4b507cf150042c369edcf',
'itr_transport.py':'d92c5b2bbb3f6d7c4d0b9e58d006b9064238c8ec',
'itr_v2.py':'84ccafd4b832abbb3ec39f59e9b9c73539e06096',
'itr_watch.py':'54d20803f5883219667b64b561c7b703795187aa'}

def build(target,core=False):
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(base_build(pathlib.Path(tmp)/'base.pyz')) as z:
            files={n:z.read(n) for n in z.namelist() if n not in ('__main__.py','MANIFEST.json')}
    if blob(files['itr_ascension.py'])!='4e2d77b782e33e9f03635708aa0f61cf0455d1f0': raise ValueError('runtime pin')
    if not core:
        for n,h in PINS.items():
            data=(ROOT/n).read_bytes()
            if blob(data)!=h: raise ValueError('legacy pin: '+n)
            files[n]=data
    files['closure-prompt.zsh']=(ROOT/'closure-prompt.zsh').read_bytes()
    files['itr_closure.py']=(ROOT/'itr_closure.py').read_bytes()
    files['__main__.py']=b'from itr_closure import main\nraise SystemExit(main())\n'
    files['SCOPE.txt']=b'CORE TEST ONLY; legacy modules unavailable\n' if core else b'COMPLETE PINNED LEGACY CLI + scoped relay + local socket candidate\n'
    files['MANIFEST.json']=json.dumps({n:hashlib.sha256(v).hexdigest() for n,v in files.items()},sort_keys=True,separators=(',',':')).encode()+b'\n'
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_STORED) as z:
        for n,v in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0)); i.create_system=3; i.external_attr=0o100644<<16; z.writestr(i,v)
    return target

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('output',type=pathlib.Path); p.add_argument('--core-only',action='store_true'); a=p.parse_args(); print(build(a.output,a.core_only))
