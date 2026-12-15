"""Additive R2 specialist package reconciliation; no network or installation."""
import argparse, hashlib, json, pathlib, zipfile

BASES = {
    '4a8ee569e2434c7599853f63f30a7d20de941b278a86496a90a4fe3b8498b0ae': 'core',
    '86d0259e535b53c7a62604ab5a12bf8ae98a110c53d91e2520a4f1f1d3c34c06': 'full',
}
ENTRY = '''import sys
if sys.platform not in ('darwin', 'linux') or sys.version_info < (3, 10):
    print('ITR HELD: supported Darwin/Linux Python >= 3.10 required', file=sys.stderr)
    raise SystemExit(3)
if sys.argv[1:] == ['interpreter-check']:
    print('ITR_INTERPRETER_OK')
    raise SystemExit(0)
from itr_finalization import main
raise SystemExit(main())
'''

def sha(data): return hashlib.sha256(data).hexdigest()

def replace_once(source, old, new):
    if source.count(old) != 1: raise ValueError('unexpected shell source')
    return source.replace(old, new, 1)

def adapter(source):
    if hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest() != 'f6f85d6fe1b78aca47aec37bef0386ab258868e7':
        raise ValueError('shell source pin')
    s=source.decode()
    s=replace_once(s, '$# == 2 && "$1"', '$# == 3 && "$1"')
    s=replace_once(s, 'for _itr_name in', '''[[ "$3" == /* && -f "$3" && -x "$3" && -z ${ITR_R2_PYTHON+x} ]] || return 1
command "$3" -I -B "$1" interpreter-check >/dev/null || return 1
for _itr_name in''')
    s=replace_once(s, 'autoload -Uz add-zsh-hook\n', 'autoload -Uz add-zsh-hook\ntypeset -gr ITR_R2_PYTHON="$3"\n')
    s=replace_once(s, 'local status\n', 'local lease_json\n')
    s=replace_once(s, 'status=$(command', 'lease_json=$(command')
    if s.count('"$status"') != 2 or s.count('command python3 -B') != 4: raise ValueError('unexpected references')
    s=s.replace('"$status"', '"$lease_json"').replace('command python3 -B', 'command "$ITR_R2_PYTHON" -I -B')
    s=replace_once(s, 'then itr-off; return 1; fi\n}', 'then itr-off; return 1; fi\n  return 0\n}')
    return s.encode()

def build(base, target):
    base=pathlib.Path(base); kind=BASES.get(sha(base.read_bytes()))
    if not kind: raise ValueError('baseline archive pin')
    with zipfile.ZipFile(base) as z:
        names=z.namelist(); manifest=json.loads(z.read('MANIFEST.json'))
        if len(names)!=len(set(names)) or set(names)!=set(manifest)|{'MANIFEST.json'}: raise ValueError('manifest names')
        files={n:z.read(n) for n in manifest}
        if any(sha(v)!=manifest[n] for n,v in files.items()): raise ValueError('manifest digest')
    files['finalization-prompt.zsh']=adapter(files['finalization-prompt.zsh'])
    files['__main__.py']=ENTRY.encode()
    files['SCOPE.txt']+=b'Specialist reconciliation: explicit interpreter binding; Python >= 3.10.\n'
    files['MANIFEST.json']=json.dumps({n:sha(v) for n,v in files.items()},sort_keys=True,separators=(',',':')).encode()+b'\n'
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_STORED) as z:
        for n,v in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0)); i.create_system=3; i.external_attr=0o100644<<16; z.writestr(i,v)
    return kind

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('base'); p.add_argument('output'); a=p.parse_args()
    kind=build(a.base,a.output); print(kind,sha(pathlib.Path(a.output).read_bytes()))
