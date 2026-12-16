"""Overlay a verified full predecessor without changing the historical builder."""
import hashlib,json,pathlib,sys,zipfile
HERE=pathlib.Path(__file__).resolve().parent
BASE='86d0259e535b53c7a62604ab5a12bf8ae98a110c53d91e2520a4f1f1d3c34c06'
REPLACE=('itr_terminal.py','itr_session.py','itr_terminal_cli.py','itr_finalization.py','itr_witness.py')
def build(source,target):
    source=pathlib.Path(source)
    if hashlib.sha256(source.read_bytes()).hexdigest()!=BASE: raise ValueError('predecessor pin')
    with zipfile.ZipFile(source) as z:
        files={n:z.read(n) for n in z.namelist() if n!='MANIFEST.json'}
        if json.loads(z.read('MANIFEST.json'))!={n:hashlib.sha256(v).hexdigest() for n,v in files.items()}: raise ValueError('manifest')
    for n in REPLACE: files[n]=(HERE/n).read_bytes()
    files['SCOPE.txt']=b'Absolute Closure research overlay; no sandbox, no transport promotion, external witness not qualified.\n'
    files['MANIFEST.json']=json.dumps({n:hashlib.sha256(v).hexdigest() for n,v in files.items()},sort_keys=True,separators=(',',':')).encode()+b'\n'
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_STORED) as z:
        for n,v in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0)); i.create_system=3;i.external_attr=0o100644<<16; z.writestr(i,v)
if __name__=='__main__':build(*sys.argv[1:])
