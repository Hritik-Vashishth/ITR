"""Reproducible R2 package; explicit core-only fixture or full legacy runtime."""
import argparse, hashlib, json, os, pathlib, stat, tempfile, zipfile
from build_closure import build as previous, PINS
from build_ascension import blob
ROOT=pathlib.Path(__file__).resolve().parent

def build(target,core=False):
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(previous(pathlib.Path(tmp)/'r1.pyz',core)) as z:
            files={n:z.read(n) for n in z.namelist() if n not in ('__main__.py','MANIFEST.json','SCOPE.txt')}
    for n in ('itr_transport.py','itr_security.py'):
        data=(ROOT/n).read_bytes()
        if blob(data)!=PINS[n]: raise ValueError('native dependency pin')
        files[n]=data
    for n in ('itr_finalization.py','finalization-prompt.zsh'): files[n]=(ROOT/n).read_bytes()
    files['__main__.py']=b'from itr_finalization import main\nraise SystemExit(main())\n'
    files['SCOPE.txt']=b'CORE fixture + native ITR/2; no complete legacy CLI\n' if core else b'FULL pinned legacy CLI + native ITR/2 + lease + local socket fixture\n'
    files['MANIFEST.json']=json.dumps({n:hashlib.sha256(v).hexdigest() for n,v in files.items()},sort_keys=True,separators=(',',':')).encode()+b'\n'
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_STORED) as z:
        for n,v in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0)); i.create_system=3; i.external_attr=0o100644<<16; z.writestr(i,v)
    return target

def replace_isolated(root, source, digest, expected_current):
    """Owner-controlled test directory only. CAS + atomic replacement; no global install."""
    from itr_ascension import private, locked
    root=private(root); target=root/'candidate.pyz'
    with locked(root):
        if target.is_symlink(): raise ValueError('symlink held')
        if target.exists():
            if not stat.S_ISREG(target.lstat().st_mode): raise ValueError('target type')
            current=hashlib.sha256(target.read_bytes()).hexdigest()
        else: current=None
        if current!=expected_current: raise ValueError('current pin')
        data=pathlib.Path(source).read_bytes()
        if hashlib.sha256(data).hexdigest()!=digest: raise ValueError('source pin')
        fd,name=tempfile.mkstemp(dir=root)
        try:
            with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(name,target)
            d=os.open(root,os.O_RDONLY)
            try: os.fsync(d)
            finally: os.close(d)
        finally:
            if os.path.exists(name): os.unlink(name)
        return target

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('output',type=pathlib.Path); p.add_argument('--core-only',action='store_true'); a=p.parse_args(); print(build(a.output,a.core_only))
