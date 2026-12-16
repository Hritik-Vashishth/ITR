"""Opt-in project-aware capture. No shell history, arbitrary remote commands or global last pointer."""
import argparse
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

import itr_outbox as out
import itr_security
import itr_terminal as terminal

LABEL = 'org.itr.session-relay'


def repo_from_remote(remote):
    m = re.fullmatch(r'(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?', remote.strip())
    if not m or m[1].split('/')[1] in ('.', '..'):
        raise ValueError('Unsupported GitHub origin')
    return m[1].lower()


def route_for(cfg, cwd, explicit=None):
    if explicit is not None:
        out.need(explicit in cfg['routes'], 'Unregistered project')
        return explicit
    remote = subprocess.check_output(['git', '-C', str(cwd), 'remote', 'get-url', 'origin'], stderr=subprocess.DEVNULL, text=True, timeout=10)
    repo = repo_from_remote(remote)
    matches = [k for k,v in cfg['routes'].items() if v.split('#')[0].lower() == repo]
    out.need(matches and len({cfg['routes'][k].lower() for k in matches}) == 1, 'No unique authorized route for Git origin; use an explicit project')
    return next((k for k in matches if k.lower() == repo.split('/')[1]), sorted(matches)[0])


def capture_authorization(root, cfg, route, *, strict=False):
    """Capture a fixed authorization snapshot; absence permits explicit local mode only."""
    import copy
    import itr_live
    cfg = copy.deepcopy(cfg)
    def live():
        try:
            (root/'live.json').lstat()
        except FileNotFoundError:
            return None
        value = out.read(root/'live.json')
        if not isinstance(value,dict):
            raise ValueError('invalid live authorization')
        return value
    def guard_presence():
        def present(p):
            try: p.lstat(); return True
            except FileNotFoundError: return False
        return tuple(present(root/name) for name in ('guard-policy.json','guard.key'))
    try:
        initial = live()
        guards = guard_presence()
        if initial is None:
            if strict or any(guards):
                raise ValueError('live authorization required')
            key = None
        else:
            if not isinstance(initial,dict) or initial.get('enabled') is not True:
                raise ValueError('live authorization disabled')
            key = itr_live.guarded_key(root,cfg,initial)
        initial = copy.deepcopy(initial)
    except Exception:
        return lambda: False
    def authorized():
        try:
            current = out.read(root/'config.json')
            if current != cfg or current['routes'].get(route) != cfg['routes'][route]:
                return False
            observed = live()
            if observed != initial or guard_presence() != guards:
                return False
            if observed is None:
                return not strict
            return (observed.get('enabled') is True
                    and itr_live.guarded_key(root,current,observed) == key)
        except Exception:
            return False
    return authorized


def capture(root, cfg, route, argv, *, bounded=False, timeout=terminal.DEFAULT_TIMEOUT, rss_limit=None, cgroup_root=None, hard_memory_limit=None, pids_limit=128):
    out.need(bool(argv), 'Designated command required')
    out.need(route in cfg['routes'], 'Unregistered capture route')
    runs = out.rootdir(root / 'sessions')
    folder = runs / uuid.uuid4().hex
    folder.mkdir(mode=0o700)
    meta = {'schema':1, 'session':folder.name, 'route':route, 'status':'RUNNING', 'exit':None, 'capture_pid':os.getpid(), 'started_at':time.time()}
    if bounded:
        meta.update(adapter='terminal-v1', destination=cfg['routes'][route])
        if cgroup_root is not None:
            meta.update(supervision='linux-cgroup-v2', hard_memory_limit=hard_memory_limit, pids_limit=pids_limit)
    out.save(folder / 'state.json', meta, create=True)
    path = folder / 'capture.log'
    print('ITR session:', folder.name, 'project:', route, flush=True)
    code = 127
    try:
        with path.open('xb') as log:
            if bounded:
                def started(pid):
                    meta['child_pid'] = pid
                    out.save(folder / 'state.json', meta)
                def emit(chunk):
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                authorized = capture_authorization(root,cfg,route,strict=cgroup_root is not None)
                code = terminal.capture_bytes(argv, log, emit, limit=out.LIMIT-4096, timeout=timeout, started=started, authorized=authorized, rss_limit=rss_limit, cgroup_root=cgroup_root, hard_memory_limit=hard_memory_limit, pids_limit=pids_limit)
            else:
                with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
                    while chunk := child.stdout.read1(65536):
                        log.write(chunk)
                        log.flush()
                        sys.stdout.buffer.write(chunk)
                        sys.stdout.buffer.flush()
                    code = child.wait()
            log.flush()
            os.fsync(log.fileno())
    except terminal.CaptureHeld as exc:
        meta.update(status='HELD', reason=exc.reason, exit=exc.code, completed_at=time.time())
        if getattr(exc, 'cleanup_failure', None):
            meta['cleanup_failure'] = exc.cleanup_failure
        out.save(folder / 'state.json', meta)
        return exc.code
    except BaseException as exc:
        meta.update(status='HELD', reason=type(exc).__name__)
        if getattr(exc, 'cleanup_failure', None):
            meta['cleanup_failure'] = exc.cleanup_failure
        out.save(folder / 'state.json', meta)
        raise
    meta.update(status='COMPLETED', exit=code, completed_at=time.time())
    out.save(folder / 'state.json', meta)
    try:
        with out.lock(folder, 'stage.lock'):
            stage(root, cfg, folder)
    except (OSError, ValueError) as exc:
        print('ITR evidence retained for worker:', type(exc).__name__, file=sys.stderr)
    return code if code >= 0 else 128 - code


def stage(root, cfg, folder):
    # Reusable after a crash between completion and queue publication; content identity deduplicates.
    out.private(folder, True)
    meta = out.read(folder / 'state.json')
    if meta['status'] != 'COMPLETED':
        return meta['status']
    if meta.get('adapter') == 'terminal-v1' and cfg['routes'].get(meta['route']) != meta.get('destination'):
        meta.update(status='HELD', reason='ROUTE_CHANGED')
        out.save(folder / 'state.json', meta)
        return 'HELD'
    path = folder / 'capture.log'
    out.private(path)
    if path.stat().st_size > out.LIMIT - 4096:
        meta.update(status='HELD', reason='CAPTURE_TOO_LARGE')
    else:
        data = path.read_bytes()
        header = json.dumps({'schema':'itr.session.v1','session':meta['session'],'project':meta['route'],'exit':meta['exit']}, sort_keys=True).encode() + b'\n'
        payload = header + data
        if itr_security.screen(io.BytesIO(payload)):
            meta.update(status='HELD', reason='SENSITIVE_PATTERN')
        else:
            receipt = folder / 'receipt'
            if receipt.exists():
                out.private(receipt)
                out.need(receipt.read_bytes() == payload, 'Session receipt mismatch')
            else:
                # Atomic create-only publication, then enqueue immutable bytes.
                fd, tmp = tempfile.mkstemp(dir=folder)
                try:
                    with os.fdopen(fd, 'wb') as f:
                        f.write(payload); f.flush(); os.fsync(f.fileno())
                    os.link(tmp, receipt); out.sync(folder)
                finally:
                    os.unlink(tmp)
            with out.lock(root, 'submit.lock'):
                key = out.enqueue(root, cfg, meta['route'], receipt)
            meta.update(status='QUEUED', outbox=key)
    out.save(folder / 'state.json', meta)
    print('ITR session evidence:', meta['status'], flush=True)
    return meta['status']


def sweep(root, cfg):
    runs = out.rootdir(root / 'sessions')
    for folder in runs.iterdir():
        if not re.fullmatch(r'[0-9a-f]{32}', folder.name):
            continue
        try:
            out.private(folder, True)
            with out.lock(folder, 'stage.lock'):
                stage(root, cfg, folder)
        except (OSError, ValueError, KeyError):
            continue


def route_registry(root, routes, executable):
    path = root / 'config.json'
    gh = shutil.which('gh') or ''
    if not path.exists():
        return out.configure(root, routes, executable, gh)
    prior = out.read(path)
    out.need(prior['itr'] == executable and prior['gh'] == gh, 'Existing executable bindings differ')
    for k, v in routes.items():
        out.need(re.fullmatch(r'[a-z][a-z0-9-]*', k) and out.ROUTE.fullmatch(v), 'Invalid route registry')
        out.need(k not in prior['routes'] or prior['routes'][k] == v, 'Existing route cannot be remapped')
    merged = {**prior['routes'], **routes}
    for dest in set(merged.values()):
        out.check_private(prior, dest)
    cfg = {**prior, 'routes': merged}
    if cfg != prior:
        out.save(path, cfg)
    return cfg


def agent(root, executable):
    out.need(sys.platform == 'darwin', 'Automatic macOS service requires Darwin')
    # Stable Homebrew bin path, not a versioned Cellar path or a zipapp module path.
    exe = Path(executable)
    out.need(exe.is_absolute() and os.access(exe, os.X_OK), 'Stable ITR executable required')
    agents = Path.home() / 'Library/LaunchAgents'
    agents.mkdir(exist_ok=True)
    p = agents / (LABEL + '.plist')
    cfg = out.read(root / 'config.json')
    env = {'HOME':str(Path.home()), 'PATH':str(exe.parent)+':'+str(Path(cfg['gh']).parent)+':/usr/bin:/bin:/usr/sbin:/sbin'}
    for k in ('GH_CONFIG_DIR','XDG_CONFIG_HOME'):
        if os.environ.get(k): env[k] = os.environ[k]
    raw = plistlib.dumps(dict(Label=LABEL, ProgramArguments=[str(exe),'session','--root',str(root),'pump'], EnvironmentVariables=env, RunAtLoad=True, StartInterval=60))
    if p.exists():
        out.need(not p.is_symlink() and p.read_bytes() == raw, 'Existing session service differs; no overwrite')
    else:
        with p.open('xb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
    domain = 'gui/' + str(os.getuid())
    if subprocess.run(['/bin/launchctl','print',domain+'/'+LABEL],capture_output=True).returncode:
        out.run(['/bin/launchctl','bootstrap',domain,str(p)])
    out.run(['/bin/launchctl','print',domain+'/'+LABEL])


def main(argv):
    os.umask(0o077)
    p = argparse.ArgumentParser(prog='itr session')
    p.add_argument('--root',type=Path,default=Path.home()/'.itr/outbox')
    sub = p.add_subparsers(dest='action',required=True)
    e = sub.add_parser('enable'); e.add_argument('--route',action='append',required=True); e.add_argument('--consent',action='store_true'); e.add_argument('--executable',default=shutil.which('itr')); e.add_argument('--agent',action='store_true')
    r = sub.add_parser('run'); r.add_argument('--project'); r.add_argument('command',nargs=argparse.REMAINDER)
    sub.add_parser('pump'); sub.add_parser('status'); sub.add_parser('stop'); sub.add_parser('resume')
    a = sub.add_parser('submit'); a.add_argument('--project'); a.add_argument('--uncertain',action='store_true'); a.add_argument('receipt',type=Path)
    args = p.parse_args(argv)
    root = out.rootdir(args.root)
    if args.action == 'enable':
        out.need(args.consent, 'Explicit scoped auto-delivery consent required')
        routes = dict(x.split('=',1) for x in args.route)
        out.need(len(routes)==len(args.route),'Duplicate project alias')
        with out.lock(root,'config.lock'):
            route_registry(root,routes,args.executable or '')
            if args.agent:
                agent(root,args.executable)
                out.save(root/'pause.json', {'paused':False})
        print('ITR session relay enabled')
        return 0
    cfg = out.read(root/'config.json')
    if args.action == 'resume':
        with out.lock(root,'worker.lock'):
            if sys.platform == 'darwin': agent(root,cfg['itr'])
            out.save(root/'pause.json',{'paused':False})
        print('ITR session worker resumed')
        return 0
    if args.action == 'stop':
        with out.lock(root,'worker.lock'):
            out.save(root/'pause.json',{'paused':True})
        if sys.platform == 'darwin':
            domain = 'gui/' + str(os.getuid()) + '/' + LABEL
            if subprocess.run(['/bin/launchctl','print',domain],capture_output=True).returncode == 0:
                out.run(['/bin/launchctl','bootout',domain])
        print('ITR session worker stopped; evidence retained')
        return 0
    if args.action == 'run':
        route = route_for(cfg,Path.cwd(),args.project)
        argv = args.command[1:] if args.command[:1]==['--'] else args.command
        return capture(root,cfg,route,argv)
    if args.action == 'submit':
        route = route_for(cfg,Path.cwd(),args.project)
        with out.lock(root,'submit.lock'):
            print('ITR outbox:',out.enqueue(root,cfg,route,args.receipt,args.uncertain))
    elif args.action == 'pump':
        with out.lock(root,'worker.lock'):
            pause = root/'pause.json'
            if pause.exists() and out.read(pause).get('paused') is True:
                print('ITR worker paused; evidence retained')
                return 0
            import itr_live
            sweep(root,cfg)
            requests = itr_live.poll(root,cfg)
            print(json.dumps({'requests':requests,'outbox':out.pump(root,cfg)},sort_keys=True))
    else:
        runs=out.rootdir(root/'sessions')
        jobs = {f.stem:{k:v for k,v in out.read(f).items() if k != 'data'} for f in root.glob('*.json') if re.fullmatch(r'[0-9a-f]{64}\.json',f.name)}
        print(json.dumps({'routes':cfg['routes'],'sessions':[out.read(f/'state.json') for f in runs.iterdir() if re.fullmatch(r'[0-9a-f]{32}',f.name) and (f/'state.json').is_file()],'outbox':jobs},sort_keys=True))
    return 0
