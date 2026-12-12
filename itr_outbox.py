"""Persistent, explicitly scoped receipt outbox; reuse the installed ITR CLI."""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import io
import itr_security
import itr_guard as guard
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

LIMIT = 16 * 1024 * 1024
LABEL = 'org.itr.outbox'
ROUTE = re.compile(r'([A-Za-z0-9-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path, directory=False):
    s = path.lstat()
    need((stat.S_ISDIR if directory else stat.S_ISREG)(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077, 'Unsafe private path: ' + str(path))


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, value, create=False):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(value, f, sort_keys=True, separators=(',', ':'))
            f.flush()
            os.fsync(f.fileno())
        if create:
            os.link(tmp, path)
        else:
            os.replace(tmp, path)
        sync(path.parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077, 'Unsafe private record')
        raw = f.read(24 * 1024 * 1024 + 1)
    need(len(raw) <= 24 * 1024 * 1024, 'Local record exceeds limit')
    return json.loads(raw)


@contextlib.contextmanager
def lock(root, name):
    fd = os.open(root / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+b') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077, 'Unsafe outbox lock')
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def rootdir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    private(path, True)
    return path


def run(argv, timeout=45):
    return guard.bounded_run(argv, timeout=timeout)


def configure(root, routes, itr, gh):
    need(routes and all(re.fullmatch(r'[a-z][a-z0-9-]*', k) and ROUTE.fullmatch(v) for k, v in routes.items()), 'Invalid route registry')
    for exe in (itr, gh):
        need(Path(exe).is_absolute() and os.access(exe, os.X_OK), 'Existing executable required')
    cfg = dict(schema=1, routes=routes, itr=itr, gh=gh)
    for dest in set(routes.values()):
        check_private(cfg, dest)
    p = root / 'config.json'
    if p.exists():
        need(read(p) == cfg, 'Existing configuration differs; not overwritten')
    else:
        save(p, cfg, create=True)
    return cfg


def check_private(cfg, dest):
    repo, issue = ROUTE.fullmatch(dest).groups()
    v = json.loads(run([cfg['gh'], 'api', '--hostname', 'github.com', 'repos/' + repo]))
    need(v.get('private') is True and v.get('visibility') == 'private' and v.get('full_name', '').lower() == repo.lower(), 'Private route not verified')
    return repo, issue


def enqueue(root, cfg, route, source, uncertain=False):
    need(route in cfg['routes'], 'Unregistered route')
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid(), 'Expected owner regular receipt')
        data = f.read(LIMIT + 1)
    need(0 < len(data) <= LIMIT, 'Receipt size outside bounds')
    need(not itr_security.screen(io.BytesIO(data)), 'Sensitive evidence held locally')
    dest = cfg['routes'][route]
    sha = digest(data)
    key = digest(json.dumps([dest.lower(), sha]).encode())
    p = root / (key + '.json')
    if p.exists():
        prior = read(p)
        need(prior['dest'] == dest and prior['sha256'] == sha, 'Outbox identity collision')
        return key
    save(p, dict(schema=1, route=route, dest=dest, sha256=sha, data=base64.b64encode(data).decode(), status='UNCONFIRMED' if uncertain else 'QUEUED'), create=True)
    return key


def process(root, cfg, p):
    v = read(p)
    if v['status'] == 'SENDING':
        v['status'] = 'UNCONFIRMED'
        save(p, v)
    if v['status'] not in ('QUEUED', 'UNCONFIRMED'):
        return v['status']
    data = base64.b64decode(v['data'], validate=True)
    need(0 < len(data) <= LIMIT and digest(data) == v['sha256'], 'Queued receipt digest mismatch')
    need(cfg['routes'].get(v['route']) == v['dest'], 'Route binding mismatch')
    need(p.stem == digest(json.dumps([v['dest'].lower(), v['sha256']]).encode()), 'Outbox filename identity mismatch')
    need(not itr_security.screen(io.BytesIO(data)), 'Sensitive evidence held locally')
    if v['status'] == 'UNCONFIRMED':
        return reconcile(root, cfg, p, v, data)
    repo, issue = check_private(cfg, v['dest'])
    with tempfile.TemporaryDirectory(dir=root) as d:
        payload = Path(d) / 'receipt'
        payload.write_bytes(data)
        v['status'] = 'SENDING'
        save(p, v)
        try:
            out = run([cfg['itr'], 'relay', '--source', 'file:' + str(payload), '--destination', 'github:' + v['dest'], '--reviewed', '--expected-sha256', v['sha256']], timeout=600).decode()
            ids = re.findall(r'^Receipt: https://github\.com/' + re.escape(repo) + r'/issues/' + issue + r'#issuecomment-([1-9][0-9]*)\s*$', out, re.M)
            need(len(set(ids)) == 1, 'Unconfirmed receipt URL')
            cid = ids[0]
            fetched = run([cfg['itr'], 'fetch', '--repo', repo, '--issue', issue, '--comment', cid], timeout=600)
            need(fetched == data, 'Receipt readback mismatch')
            v.update(status='VERIFIED', receipt=int(cid))
        except Exception as exc:
            v.update(status='UNCONFIRMED', failure=type(exc).__name__)
        save(p, v)
    return v['status']


def reconcile(root, cfg, p, v, data):
    # Read-only, bounded reconciliation. Absence or duplicates never authorize a POST.
    now = time.time()
    if v.get('readbacks', 0) >= 3 or now - v.get('last_readback', 0) < 900:
        return 'UNCONFIRMED'
    v.update(readbacks=v.get('readbacks', 0) + 1, last_readback=now)
    save(p, v)
    try:
        repo, issue = check_private(cfg, v['dest'])
        expr = '.[] | select(.body | startswith("ITR/2 RECEIPT\\n")) | select((try (.body | split("\\n")[1] | fromjson | .sha256) catch "") == ' + json.dumps(v['sha256']) + ') | .id'
        raw = run([cfg['gh'], 'api', '--hostname', 'github.com', '--paginate', 'repos/' + repo + '/issues/' + issue + '/comments?per_page=100', '--jq', expr], timeout=180)
        ids = raw.decode().split()
        if len(ids) != 1 or not re.fullmatch(r'[1-9][0-9]*', ids[0]):
            return 'UNCONFIRMED'
        fetched = run([cfg['itr'], 'fetch', '--repo', repo, '--issue', issue, '--comment', ids[0]], timeout=600)
        need(fetched == data, 'Reconciliation byte mismatch')
        v.update(status='VERIFIED', receipt=int(ids[0]))
        save(p, v)
    except Exception:
        return 'UNCONFIRMED'
    return v['status']


def pump(root, cfg):
    results = {}
    for p in sorted(root.glob('*.json')):
        if not re.fullmatch(r'[0-9a-f]{64}\.json', p.name):
            continue
        try:
            results[p.stem] = process(root, cfg, p)
        except Exception as exc:
            results[p.stem] = 'HELD:' + type(exc).__name__
    return results


def agent(root, cfg):
    need(sys.platform == 'darwin', 'macOS agent only')
    script = Path(__file__).resolve()
    agents = Path.home() / 'Library/LaunchAgents'
    agents.mkdir(exist_ok=True)
    p = agents / (LABEL + '.plist')
    env = {'HOME': str(Path.home()), 'PATH': str(Path(cfg['gh']).parent) + ':/usr/bin:/bin:/usr/sbin:/sbin'}
    for k in ('GH_CONFIG_DIR', 'XDG_CONFIG_HOME'):
        if os.environ.get(k):
            env[k] = os.environ[k]
    value = dict(Label=LABEL, ProgramArguments=[sys.executable, '-B', str(script), '--root', str(root), 'pump'], EnvironmentVariables=env, RunAtLoad=True, StartInterval=60)
    raw = plistlib.dumps(value)
    if p.exists():
        need(not p.is_symlink() and p.read_bytes() == raw, 'Existing agent differs; not overwritten')
    else:
        with p.open('xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
    domain = 'gui/' + str(os.getuid())
    probe = subprocess.run(['/bin/launchctl', 'print', domain + '/' + LABEL], capture_output=True)
    if probe.returncode:
        run(['/bin/launchctl', 'bootstrap', domain, str(p)])
    run(['/bin/launchctl', 'print', domain + '/' + LABEL])


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path.home() / '.itr/outbox')
    sub = parser.add_subparsers(dest='action', required=True)
    setup = sub.add_parser('setup')
    setup.add_argument('--route', action='append', required=True)
    setup.add_argument('--itr', required=True)
    setup.add_argument('--agent', action='store_true')
    submit = sub.add_parser('submit')
    submit.add_argument('route')
    submit.add_argument('receipt', type=Path)
    submit.add_argument('--uncertain', action='store_true')
    sub.add_parser('pump')
    sub.add_parser('status')
    args = parser.parse_args()
    root = rootdir(args.root)
    if args.action == 'setup':
        with lock(root, 'config.lock'):
            routes = dict(x.split('=', 1) for x in args.route)
            need(len(routes) == len(args.route), 'Duplicate route name')
            cfg = configure(root, routes, args.itr, shutil.which('gh') or '')
            if args.agent:
                agent(root, cfg)
            print('ITR outbox configured')
    else:
        cfg = read(root / 'config.json')
        if args.action == 'submit':
            with lock(root, 'submit.lock'):
                print('ITR outbox:', enqueue(root, cfg, args.route, args.receipt, args.uncertain))
        elif args.action == 'pump':
            with lock(root, 'worker.lock'):
                print(json.dumps(pump(root, cfg), sort_keys=True))
        else:
            print(json.dumps({p.stem: {k: v for k, v in read(p).items() if k != 'data'} for p in root.glob('*.json') if re.fullmatch(r'[0-9a-f]{64}\.json', p.name)}, sort_keys=True))


if __name__ == '__main__':
    main()
