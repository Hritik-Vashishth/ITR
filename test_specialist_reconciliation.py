"""Fresh specialist-only tests; no previous suite replay or network."""
import argparse, hashlib, json, os, pathlib, shutil, sqlite3, subprocess, sys, tempfile, unittest, zipfile
from reconcile_finalization import build, sha

p=argparse.ArgumentParser(); p.add_argument('base'); p.add_argument('candidate'); args=p.parse_args()
BASE=pathlib.Path(args.base).resolve(); CAND=pathlib.Path(args.candidate).resolve()
PYTHON=str(pathlib.Path(sys.executable).resolve())
ENV={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN','GH_ENTERPRISE_TOKEN','GITHUB_ENTERPRISE_TOKEN')}

def child(argv, **kw): return subprocess.run(argv, capture_output=True, text=True, timeout=25, env=ENV, **kw)
def emit(label, obj): print(label,json.dumps(obj,sort_keys=True),flush=True)

class Tests(unittest.TestCase):
    def test_package_delta(self):
        with tempfile.TemporaryDirectory() as d:
            second=pathlib.Path(d)/'second.pyz'; kind=build(BASE,second)
            self.assertEqual(second.read_bytes(),CAND.read_bytes())
        with zipfile.ZipFile(BASE) as a, zipfile.ZipFile(CAND) as b:
            self.assertEqual(a.namelist(),b.namelist()); m=json.loads(b.read('MANIFEST.json'))
            self.assertEqual(set(m)|{'MANIFEST.json'},set(b.namelist()))
            for n,h in m.items(): self.assertEqual(sha(b.read(n)),h)
            delta=[n for n in a.namelist() if a.read(n)!=b.read(n)]
            self.assertEqual(delta,['MANIFEST.json','SCOPE.txt','__main__.py','finalization-prompt.zsh'])
            shell=b.read('finalization-prompt.zsh').decode()
            self.assertNotIn('local status',shell); self.assertNotIn('command python3',shell)
            self.assertEqual(shell.count('command "$ITR_R2_PYTHON" -I -B'),4)
        emit('SPECIALIST_PACKAGE',dict(kind=kind,bytes=CAND.stat().st_size,members=len(m)+1,sha256=sha(CAND.read_bytes()),delta=delta,repeat=True))

    def test_interpreter_guard(self):
        r=child([PYTHON,'-I','-B',str(CAND),'interpreter-check']); self.assertEqual((r.returncode,r.stdout.strip()),(0,'ITR_INTERPRETER_OK'))
        with zipfile.ZipFile(CAND) as z: entry=z.read('__main__.py').decode()
        for version,platform in [((3,9,6),'darwin'),((3,9,6),'linux'),((3,15,2),'win32')]:
            code='import sys; sys.version_info='+repr(version)+'; sys.platform='+repr(platform)+'; exec('+repr(entry)+')'
            r=child([PYTHON,'-I','-B','-c',code]); self.assertEqual(r.returncode,3); self.assertIn('ITR HELD',r.stderr)
        actual_old='not available or supported'
        apple=pathlib.Path('/usr/bin/python3')
        if sys.platform=='darwin' and apple.is_file():
            v=child([str(apple),'-I','-B','-c','import sys; print(int(sys.version_info < (3,10)))'])
            if v.returncode==0 and v.stdout.strip()=='1':
                r=child([str(apple),'-I','-B',str(CAND),'interpreter-check']); self.assertEqual(r.returncode,3); self.assertIn('ITR HELD',r.stderr); actual_old='rejected'
        emit('SPECIALIST_GUARD',dict(actual_supported=True,synthetic_rejections=3,actual_old_apple=actual_old,python=PYTHON,version=sys.version.split()[0]))

    def test_shell_binding(self):
        zsh=shutil.which('zsh')
        if not zsh: self.skipTest('zsh unavailable; owner Mac pending')
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d); shell=root/'adapter.zsh'
            with zipfile.ZipFile(CAND) as z: shell.write_bytes(z.read('finalization-prompt.zsh'))
            decoy=root/'bin'; decoy.mkdir(); fake=decoy/'python3'; fake.write_text('#!/bin/sh\nexit 99\n'); fake.chmod(0o700)
            paths=root/'paths'; parent=root/'leases'
            script='''PROMPT='%n@%m %~ %# '; old=$PROMPT
source "$1" "$2" "$3" /bin/false >/dev/null 2>&1 && exit 9
[[ "$PROMPT" == "$old" && ! -e "$3" && ${+functions[itr-on]} == 0 ]] || exit 8
source "$1" "$2" "$3" "$4" || exit 10
PATH="$6:$PATH"; rehash
[[ "$ITR_R2_PYTHON" == "$4" ]] || exit 21
itr-on fixture/private 1 || exit 11; first=$ITR_R2_SCOPE; print -r -- "$first" > "$5"
[[ "$PROMPT" == '%F{green}{ITR:ON}%f'"$old" ]] || exit 12
itr-on fixture/private 1 || exit 13; [[ "$first" == "$ITR_R2_SCOPE" ]] || exit 14
itr-on fixture/other 2 && exit 15
print -P -- "$PROMPT"; ITR_R2_START=0; _itr_r2_tick; [[ "$PROMPT" == "$old" && -z "$ITR_R2_SCOPE" ]] || exit 16
itr-on fixture/private 1 || exit 17; print -r -- "$ITR_R2_SCOPE" >> "$5"
PROMPT=changed; itr-off && exit 18; [[ "$PROMPT" == changed ]] || exit 19
PROMPT=$old; itr-on fixture/private 1 || exit 20; print -r -- "$ITR_R2_SCOPE" >> "$5"
exit 0
'''
            r=child([zsh,'-f','-c',script,'fixture',str(shell),str(CAND),str(parent),PYTHON,str(paths),str(decoy)])
            emit('SPECIALIST_SHELL_CHILD',dict(exit=r.returncode,stdout=r.stdout,stderr=r.stderr))
            self.assertEqual(r.returncode,0); self.assertEqual(r.stderr,''); self.assertIn('\x1b[32m{ITR:ON}\x1b[39m',r.stdout)
            leases=paths.read_text().splitlines(); self.assertEqual(len(leases),3)
            for path in leases:
                with sqlite3.connect(pathlib.Path(path)/'lease.db') as db:
                    self.assertEqual(db.execute('SELECT active FROM lease').fetchone(),(0,))
                db.close()
            emit('SPECIALIST_SHELL',dict(path_decoy=True,unsupported_source_denied=True,route_lock=True,repeat=True,expiry_restored=True,changed_prompt_preserved=True,revoked=3))

if __name__=='__main__': unittest.main(argv=[sys.argv[0]],verbosity=2)
