"""Deterministic additive G04 overlay; consumes exact previously qualified candidate."""
import hashlib,json,pathlib,sys,zipfile
HERE=pathlib.Path(__file__).resolve().parent
PIN='8c062476e887adcda1b9f0bfe1ad9ba0e584fb0a922b7b2ace86367302260ee8'
REPLACE=('itr_terminal.py','itr_terminal_cli.py','itr_session.py','itr_cgroup.py')
def digest(b):return hashlib.sha256(b).hexdigest()
def build(source,target):
    source=pathlib.Path(source)
    if digest(source.read_bytes())!=PIN:raise ValueError('predecessor pin')
    with zipfile.ZipFile(source) as z:
        files={n:z.read(n) for n in z.namelist() if n!='MANIFEST.json'}
        if json.loads(z.read('MANIFEST.json'))!={n:digest(b) for n,b in files.items()}:raise ValueError('manifest')
    for n in REPLACE:files[n]=(HERE/n).read_bytes()
    files['SCOPE.txt']+=b'G04 opt-in Linux cgroup-v2 research overlay; unsupported strict platforms held; not same-UID sandbox.\n'
    files['MANIFEST.json']=json.dumps({n:digest(b) for n,b in files.items()},sort_keys=True,separators=(',',':')).encode()+b'\n'
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_STORED) as z:
        for n,b in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;z.writestr(i,b)
if __name__=='__main__':build(*sys.argv[1:])
