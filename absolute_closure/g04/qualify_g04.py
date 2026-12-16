"""Independent new G04 delta checks; no previously accepted cohort replay.

Default checks fail-closed admission and process gate. To exercise actual kernel
fixtures, supply --cgroup-root to an existing privately delegated cgroup-v2 root.
No control files in the parent are changed and no sudo/installation is invoked.
"""
import argparse, io, json, os, pathlib, signal, subprocess, sys, tempfile, time, unittest
from unittest import mock

def run(package,delegation=None):
    sys.path.insert(0,str(package))
    import itr_terminal as term
    import itr_cgroup
    assert str(package) in term.__file__ and str(package) in itr_cgroup.__file__
    class Controls(unittest.TestCase):
        def invoke(self,*args,**kwargs):
            out=io.BytesIO()
            rc=term.capture_bytes([sys.executable,'-I','-B','-c',*args],out,lambda _:None,limit=2048,timeout=3,**kwargs)
            return rc,out.getvalue()
        def test_no_live_authorization_fails_before_execution(self):
            with tempfile.TemporaryDirectory() as d:
                marker=pathlib.Path(d)/'marker'
                with self.assertRaises(term.CaptureHeld) as e:
                    self.invoke('import pathlib,sys;pathlib.Path(sys.argv[1]).touch()',str(marker),cgroup_root=d,hard_memory_limit=64*1024*1024)
                self.assertEqual(e.exception.reason,'CGROUP_REQUIRES_LIVE_AUTHORIZATION')
                self.assertFalse(marker.exists())
        def test_fake_delegation_denied_before_execution(self):
            with tempfile.TemporaryDirectory() as d:
                marker=pathlib.Path(d)/'marker'
                # Existing ordinary directory cannot substitute for real cgroupfs.
                with self.assertRaises(term.CaptureHeld) as e:
                    self.invoke('import pathlib,sys;pathlib.Path(sys.argv[1]).touch()',str(marker),cgroup_root=d,hard_memory_limit=64*1024*1024,authorized=lambda:True)
                self.assertIn(e.exception.reason,('CGROUP_V2_UNAVAILABLE','STRICT_ISOLATION_UNSUPPORTED_PLATFORM'))
                self.assertFalse(marker.exists())
        def test_unsupported_darwin_strict_denial(self):
            with tempfile.TemporaryDirectory() as d:
                marker=pathlib.Path(d)/'marker'
                with mock.patch.object(sys,'platform','darwin'):
                    with self.assertRaises(term.CaptureHeld) as e:
                        self.invoke('import pathlib,sys;pathlib.Path(sys.argv[1]).touch()',str(marker),cgroup_root=d,hard_memory_limit=64*1024*1024,authorized=lambda:True)
                self.assertEqual(e.exception.reason,'STRICT_ISOLATION_UNSUPPORTED_PLATFORM')
                self.assertFalse(marker.exists())
        def test_missing_memory_limit_denied(self):
            with self.assertRaises(term.CaptureHeld) as e:
                self.invoke('raise SystemExit(88)',cgroup_root='/sys/fs/cgroup',authorized=lambda:True)
            self.assertEqual(e.exception.reason,'CGROUP_REQUIRES_DELEGATION_AND_MEMORY_LIMIT')
        def test_gate_rejects_before_workload(self):
            with tempfile.TemporaryDirectory() as d:
                marker=pathlib.Path(d)/'marker'
                r,w=os.pipe()
                with subprocess.Popen([sys.executable,'-I','-S','-B','-c',itr_cgroup.GATE,str(r),sys.executable,'-I','-B','-c','import pathlib,sys;pathlib.Path(sys.argv[1]).touch()',str(marker)],pass_fds=(r,)) as proc:
                    os.close(r);os.close(w)
                    self.assertEqual(proc.wait(timeout=2),125)
                self.assertFalse(marker.exists())
        def test_gate_release_executes_reviewed_argv(self):
            r,w=os.pipe()
            with subprocess.Popen([sys.executable,'-I','-S','-B','-c',itr_cgroup.GATE,str(r),sys.executable,'-I','-B','-c','print("GATE_RELEASED")'],pass_fds=(r,),stdout=subprocess.PIPE) as proc:
                os.close(r);os.write(w,b'G');os.close(w)
                out,_=proc.communicate(timeout=2)
                self.assertEqual((proc.returncode,out),(0,b'GATE_RELEASED\n'))
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        return 1
    print('G04_CONTROL_FIXTURES_PASS; not kernel containment qualification')
    if delegation is None:
        print('G04_KERNEL_HELD: no real private cgroup-v2 delegation provided')
        return 2
    try:
        a=itr_cgroup.Scope(delegation,128*1024*1024)
        a.close()
    except (OSError,ValueError,KeyError) as e:
        print('G04_KERNEL_HELD:',type(e).__name__,str(e))
        return 2
    mem=64*1024*1024
    def capture(argv,*,auth=lambda:True,limit=4096,timeout=3,memory=mem,started=None):
        out=io.BytesIO(); start=time.monotonic()
        try:
            rc=term.capture_bytes(argv,out,lambda _:None,limit=limit,timeout=timeout,authorized=auth,
                cgroup_root=delegation,hard_memory_limit=memory,started=started)
            return rc,out.getvalue(),time.monotonic()-start
        except term.CaptureHeld as e:
            print('G04_HELD',e.reason,'elapsed',time.monotonic()-start,flush=True);raise
    def py(code,*args):
        return [sys.executable,'-I','-B','-c',code,*args]
    rc,out,dt=capture(py('print("kernel fixture")'))
    assert rc==0 and out==b'kernel fixture\n';print('G04_KERNEL_NORMAL',dt)
    def held(reason,argv,**options):
        try:capture(argv,**options)
        except term.CaptureHeld as exc:
            assert exc.reason==reason and not getattr(exc,'cleanup_failure',None),exc
        else:raise AssertionError('expected hold '+reason)
    held('CAPTURE_TOO_LARGE',py('print("x"*4096)'),limit=64)
    held('CAPTURE_TIMEOUT',py('import time;time.sleep(1.5)'),timeout=.15)
    held('CAPTURE_INTERRUPTED',py('import time;time.sleep(1.5)'),started=lambda _:os.kill(os.getpid(),signal.SIGTERM))
    rc,out,dt=capture(['/itr-nonexistent-executable-'+str(os.getpid())])
    assert rc!=0;print('G04_KERNEL_INVALID',rc,dt)
    start=time.monotonic()
    held('CAPTURE_AUTHORIZATION_REVOKED',py('import time;time.sleep(1.5)'),auth=lambda:time.monotonic()-start<.25)
    held('CGROUP_MEMORY_LIMIT',py('import time;a=bytearray(96*1024*1024);time.sleep(.2)'))
    # Two finite allocations exceeding the common cgroup charge, not per-process limits.
    aggregate='''import subprocess,sys,time
code='import time;x=bytearray(48*1024*1024);time.sleep(1)'
a=subprocess.Popen([sys.executable,'-I','-B','-c',code]);b=subprocess.Popen([sys.executable,'-I','-B','-c',code])
a.wait();b.wait()
'''
    held('CGROUP_MEMORY_LIMIT',py(aggregate),memory=80*1024*1024)
    # Escaped descendants each have finite self-exit fallback. Record exact
    # PID/start-time identities; never signal any PID based on marker contents.
    with tempfile.TemporaryDirectory() as d:
        marker=pathlib.Path(d)/'members'
        grandchild='''import os,pathlib,sys,time
pid=os.getpid()
tail=pathlib.Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()
with open(sys.argv[1],'a') as f:f.write(str(pid)+' '+tail[19]+'\\n');f.flush()
time.sleep(2.5)
'''
        child='''import os,pathlib,subprocess,sys,time
pid=os.getpid()
tail=pathlib.Path('/proc/'+str(pid)+'/stat').read_text().rsplit(')',1)[1].split()
with open(sys.argv[1],'a') as f:f.write(str(pid)+' '+tail[19]+'\\n');f.flush()
subprocess.Popen([sys.executable,'-I','-B','-c',sys.argv[2],sys.argv[1]],start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(2.5)
'''
        parent='''import pathlib,subprocess,sys,time
subprocess.Popen([sys.executable,'-I','-B','-c',sys.argv[2],sys.argv[1],sys.argv[3]],start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
m=pathlib.Path(sys.argv[1])
end=time.monotonic()+1
while time.monotonic()<end:
 if m.exists() and len(m.read_text().splitlines())==2:break
 time.sleep(.025)
assert m.exists() and len(m.read_text().splitlines())==2
'''
        rc,out,dt=capture(py(parent,str(marker),child,grandchild),memory=128*1024*1024)
        assert rc==0
        rows=marker.read_text().splitlines();assert len(rows)==2
        for row in rows:
            pid,start=row.split();p=pathlib.Path('/proc')/pid/'stat'
            try:tail=p.read_text().rsplit(')',1)[1].split()
            except FileNotFoundError:continue
            assert tail[19]!=start or tail[0]=='Z',('controlled process still active',pid)
        print('G04_KERNEL_ESCAPED_CHILD_GRANDCHILD_ZERO_ACTIVE',dt)
    print('G04_KERNEL_BOUNDED_REVIEWED_LINUX_FIXTURES_PASS; no malicious same-UID migration, no macOS claim')
    return 0

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('package',type=pathlib.Path);p.add_argument('--cgroup-root',type=pathlib.Path);a=p.parse_args()
    raise SystemExit(run(a.package.resolve(),a.cgroup_root))
