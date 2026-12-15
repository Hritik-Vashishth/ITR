#!/usr/bin/env python3
"""Only formerly skipped Linux full-legacy and zsh methods, on exact package."""
import argparse, hashlib, json, os, pathlib, platform, runpy, shutil, subprocess, sys, tempfile, unittest
p=argparse.ArgumentParser();p.add_argument('base',type=pathlib.Path);p.add_argument('candidate',type=pathlib.Path);p.add_argument('specialist',type=pathlib.Path);a=p.parse_args()
assert sys.platform=='linux','Linux-only gap; do not replay on Mac'
base=a.base.resolve();candidate=a.candidate.resolve();source=a.specialist.resolve()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(base)=='86d0259e535b53c7a62604ab5a12bf8ae98a110c53d91e2520a4f1f1d3c34c06'
assert sha(candidate)=='1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301'
raw=source.read_bytes();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\x00'+raw).hexdigest()=='29d378b24840364e2aaa8d9774f6d94d09ed4362'
assert shutil.which('zsh'),'zsh still unavailable'
print('LINUX_GAP_ENV',platform.machine(),sys.version.split()[0],subprocess.check_output(['zsh','--version'],text=True).strip(),flush=True)
env={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN','GH_ENTERPRISE_TOKEN','GITHUB_ENTERPRISE_TOKEN')}
with tempfile.TemporaryDirectory(prefix='itr-legacy-linux-') as d:
    r=pathlib.Path(d);f=r/'input';f.write_bytes(b'Linux full legacy acceptance\x00\xff');h=sha(f);out=r/'output';envelope=r/'envelope'
    def call(*args):return subprocess.run([sys.executable,'-I','-B',str(candidate),'legacy',*map(str,args)],check=True,capture_output=True,timeout=15,env=env)
    envelope.write_bytes(call('pack',f).stdout);verify=call('verify',envelope);assert b'VERIFIED SHA256' in verify.stdout
    call('relay','--source','file:'+str(f),'--destination','file:'+str(out),'--directory',str(r/'journal'),'--expected-sha256',h);assert out.read_bytes()==f.read_bytes()
    print('LEGACY_LINUX',json.dumps(dict(pack_verify=True,file_relay=True,sha256=h,bytes=f.stat().st_size)),flush=True)
# Directly select the one specialist method skipped on Linux; never invoke the suite.
sys.path.insert(0,str(source.parent))
sys.argv=[str(source),str(base),str(candidate)]
ns=runpy.run_path(str(source),run_name='specialist_gap')
result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([ns['Tests']('test_shell_binding')]))
if not result.wasSuccessful() or result.testsRun!=1 or result.skipped:raise SystemExit(1)
print('LINUX_GAP_EXIT=0')
