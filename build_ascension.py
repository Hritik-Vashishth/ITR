"""Deterministic, interpreter-dependent local research zipapp."""
import argparse, ast, hashlib, json, pathlib, zipfile

ROOT = pathlib.Path(__file__).resolve().parent

def blob(data): return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def build(target):
    source=(ROOT/'test_information_intelligence.py').read_bytes()
    if blob(source)!='374a418a8fc7f1d40e8a23fa44d833b64215c72c': raise ValueError('codec source pin')
    tree=ast.parse(source); names={'sha','encode','decode','parts','assemble','decide'}
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    if {n.name for n in nodes}!=names: raise ValueError('codec extraction')
    lines=source.decode().splitlines(keepends=True)
    codec='import bz2, hashlib, struct, zlib\nCAP=65536\nH=struct.Struct(\'!4sBII32s32s\')\n'+ '\n'.join(''.join(lines[n.lineno-1:n.end_lineno]) for n in nodes)
    files={'__main__.py':b'from itr_ascension import main\nraise SystemExit(main())\n','itr_ascension.py':(ROOT/'itr_ascension.py').read_bytes(),'ascension_codec.py':codec.encode()}
    license=(ROOT/'LICENSE').read_bytes()
    if blob(license)!='42da491726a242d44c5e36e35cc3b7a88f578c90': raise ValueError('license pin')
    files['LICENSE']=license
    files['MANIFEST.json']=json.dumps({k:hashlib.sha256(v).hexdigest() for k,v in files.items()},sort_keys=True,separators=(',',':')).encode()+b'\n'
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_STORED) as z:
        for k,v in sorted(files.items()):
            info=zipfile.ZipInfo(k,(1980,1,1,0,0,0)); info.create_system=3; info.external_attr=0o100644<<16
            z.writestr(info,v)
    return target

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('output',type=pathlib.Path); print(build(p.parse_args().output))
