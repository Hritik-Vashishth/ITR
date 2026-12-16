"""Opt-in Linux cgroup-v2 supervision of reviewed, same-user workloads.

Kernel memory charging and cgroup-wide kill survive setsid()/double-fork.
Not a sandbox against a malicious same-UID process, cgroup migration by the
workload, host administrative actions, or a SIGKILLed supervisor.
"""
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import time

GATE = """import os,sys
fd=int(sys.argv[1])
try:
    admitted=os.read(fd,1)==b'G'
finally:
    os.close(fd)
if not admitted: raise SystemExit(125)
os.execvp(sys.argv[2],sys.argv[2:])
"""
READ_LIMIT = 1024 * 1024

class IsolationHeld(ValueError):
    pass

def require(ok, reason):
    if not ok:
        raise IsolationHeld(reason)

def _unescape(s):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), s)

def _mount_kind(path):
    entries = []
    with open('/proc/self/mountinfo', encoding='utf-8') as src:
        for line in src:
            left, right = line.rstrip('\n').split(' - ',1)
            mp = pathlib.Path(_unescape(left.split()[4]))
            if mp == path or mp in path.parents:
                entries.append((len(mp.parts), right.split()[0]))
    return max(entries)[1] if entries else None

def _read(fd, name):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd),'rb') as f:
        b=f.read(READ_LIMIT+1)
    require(len(b)<=READ_LIMIT,'CGROUP_METADATA_LIMIT')
    return b.decode('ascii').strip()

def _write(fd,name,value):
    data=str(value).encode('ascii')
    with os.fdopen(os.open(name,os.O_WRONLY | os.O_NOFOLLOW,dir_fd=fd),'wb',buffering=0) as f:
        require(f.write(data)==len(data),'CGROUP_CONTROL_SHORT_WRITE')

def _events(fd,name):
    out={}
    for row in _read(fd,name).splitlines():
        k,v=row.split()
        require(k not in out,'CGROUP_INVALID_EVENT')
        out[k]=int(v)
    return out

def _same(fd,path):
    a,b=os.fstat(fd),path.stat(follow_symlinks=False)
    return a.st_dev==b.st_dev and a.st_ino==b.st_ino

class Scope:
    """A newly created owned leaf under a previously delegated cgroup-v2 root."""
    def __init__(self,root,memory_limit,pids_limit=128):
        require(sys.platform=='linux','STRICT_ISOLATION_UNSUPPORTED_PLATFORM')
        require(type(memory_limit) is int and 16*1024*1024<=memory_limit<=2**63-1,'INVALID_HARD_MEMORY_LIMIT')
        require(type(pids_limit) is int and 1<=pids_limit<=4096,'INVALID_PIDS_LIMIT')
        root=pathlib.Path(root)
        require(root.is_absolute(),'CGROUP_DELEGATION_MUST_BE_ABSOLUTE')
        require(root.resolve(strict=True)==root,'CGROUP_DELEGATION_SYMLINK')
        require(_mount_kind(root)=='cgroup2','CGROUP_V2_UNAVAILABLE')
        self.root=root;self.parent_fd=None;self.fd=None;self.path=None;self.child=None;self.migrated=False
        self.baseline=None;self.closed=False;self.memory_exceeded=False
        try:
            self.parent_fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            st=os.fstat(self.parent_fd)
            require(st.st_uid==os.geteuid() and not st.st_mode&0o022,'CGROUP_DELEGATION_NOT_PRIVATE_OWNER')
            require({'memory','pids'}<=set(_read(self.parent_fd,'cgroup.subtree_control').split()),'CGROUP_CONTROLLERS_NOT_DELEGATED')
            name='itr-'+secrets.token_hex(16)
            path=root/name
            os.mkdir(name,mode=0o700,dir_fd=self.parent_fd)
            self.path=path
            self.fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=self.parent_fd)
            require(os.fstat(self.fd).st_dev==st.st_dev and _mount_kind(self.path)=='cgroup2','CGROUP_WRONG_MOUNT')
            require(_read(self.fd,'cgroup.type')=='domain','CGROUP_NOT_DOMAIN')
            require(_events(self.fd,'cgroup.events')['populated']==0,'CGROUP_NOT_EMPTY')
            _write(self.fd,'memory.max',memory_limit)
            _write(self.fd,'memory.swap.max',0)
            _write(self.fd,'memory.oom.group',1)
            _write(self.fd,'pids.max',pids_limit)
            # Read back each actual control. Never alter the parent delegation.
            for name,value in (('memory.max',memory_limit),('memory.swap.max',0),('memory.oom.group',1),('pids.max',pids_limit)):
                require(_read(self.fd,name)==str(value),'CGROUP_CONTROL_READBACK')
            self.baseline=_events(self.fd,'memory.events')
            require({'oom','oom_kill'}<=self.baseline.keys(),'CGROUP_OOM_EVENTS_UNAVAILABLE')
            # Require the kernel kill control before launch, without signalling anything.
            os.close(os.open('cgroup.kill',os.O_WRONLY|os.O_NOFOLLOW,dir_fd=self.fd))
        except BaseException as error:
            try:self.close()
            except BaseException as cleanup:error.add_note('CGROUP_SETUP_CLEANUP_UNRESOLVED: '+type(cleanup).__name__)
            raise

    def spawn(self,argv,authorized):
        """Only trusted gate executes before the process is enrolled in the owned cgroup."""
        require(self.child is None and not self.closed,'CGROUP_SCOPE_REUSED')
        require(authorized() is True,'CAPTURE_AUTHORIZATION_REVOKED')
        r,w=os.pipe()
        try:
            # Isolated Python ignores caller Python imports/site variables. No shell.
            env={k:v for k,v in os.environ.items() if not k.startswith(('LD_','PYTHON'))}
            self.child=subprocess.Popen([sys.executable,'-I','-S','-B','-c',GATE,str(r),*argv],
                      stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                      start_new_session=True,pass_fds=(r,),env=env)
            os.close(r);r=None
            # The gate waits for a byte and cannot begin the reviewed workload yet.
            _write(self.fd,'cgroup.procs',self.child.pid)
            self.migrated=True
            require(str(self.child.pid) in _read(self.fd,'cgroup.procs').split(),'CGROUP_ENROLLMENT_UNCONFIRMED')
            require(_events(self.fd,'cgroup.events')['populated']==1,'CGROUP_NOT_POPULATED')
            require(authorized() is True,'CAPTURE_AUTHORIZATION_REVOKED')
            require(os.write(w,b'G')==1,'CGROUP_GATE_RELEASE_FAILED')
            return self.child
        finally:
            if r is not None:os.close(r)
            os.close(w)

    def check(self):
        require(not self.closed,'CGROUP_SCOPE_CLOSED')
        events=_events(self.fd,'memory.events')
        # Any kernel OOM admission failure is a held capture, never a successful report.
        require(all(events[k]==self.baseline[k] for k in ('oom','oom_kill')),'CGROUP_MEMORY_LIMIT')

    def close(self,timeout=2):
        """Kill this newly created scope, verify emptiness, reap only our own leader."""
        if self.closed:return
        self.closed=True
        deadline=time.monotonic()+timeout
        remaining=lambda:max(.001,deadline-time.monotonic())
        child=self.child
        try:
            if self.fd is not None:
                if self.migrated:
                    _write(self.fd,'cgroup.kill',1)
                    while _events(self.fd,'cgroup.events')['populated']:
                        require(time.monotonic()<deadline,'CGROUP_CLEANUP_UNCONFIRMED')
                        time.sleep(.01)
                    events=_events(self.fd,'memory.events')
                    self.memory_exceeded=any(events[k]!=self.baseline[k] for k in ('oom','oom_kill'))
                else:
                    # Admission may fail before migration. Closing the gate prevents execution.
                    if child is not None:
                        child.wait(timeout=remaining())
                    require(_events(self.fd,'cgroup.events')['populated']==0,'CGROUP_UNEXPECTED_POPULATION')
            if child is not None and child.returncode is None:
                child.wait(timeout=remaining())
            if self.path is not None:
                require(self.fd is not None and _same(self.fd,self.path),'CGROUP_OWNERSHIP_LOST')
                os.rmdir(self.path.name,dir_fd=self.parent_fd)
                self.path=None
        except BaseException as exc:
            # Fallback only targets our own unreaped direct child. It never signals a
            # guessed/escaped PID, and never represents unresolved cgroup cleanup as pass.
            if child is not None and child.returncode is None:
                try:
                    info=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                    if info is None or info.si_pid==0:os.kill(child.pid,9)
                    child.wait(timeout=remaining())
                except (OSError,subprocess.TimeoutExpired) as cleanup:
                    exc.add_note('OWNED_LEADER_REAP_UNRESOLVED: '+type(cleanup).__name__)
            raise
        finally:
            for fd in (self.fd,self.parent_fd):
                if fd is not None:os.close(fd)
            self.fd=self.parent_fd=None
