"""Scoped, read-only remote requests for explicitly designated ITR sessions."""
import argparse
import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import stat
import time

import itr_outbox as out
import itr_security
import itr_guard as guard

TTL = 600
TAIL = 20000
GRAMMAR = re.compile(r'ITR/REQUEST 2\n(list|snapshot ([0-9a-f]{32}))')


def stamp(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def valid(c, auth, dest, now):
    return guard.valid_request(c, auth, dest, now)


def present(path):
    return path.exists() or path.is_symlink()


def sealed_read(path):
    out.private(path)
    with path.open('rb') as f:
        return guard.strict(f.read(guard.MAX_METADATA + 1))


def guarded_key(root, cfg, auth):
    path = root / 'guard-policy.json'
    if not (auth.get('fortified') or present(path) or present(root/'guard.key')):
        return None
    key = guard.key_at(root)
    guard.admit_policy(key, sealed_read(path), auth, cfg['routes'])
    return key


def fortify(root, cfg, prior, consent):
    out.need(consent and prior.get('enabled') is True, 'Enable live requests and explicitly consent first')
    who = json.loads(out.run([cfg['gh'], 'api', '--hostname', 'github.com', 'user']))
    out.need(type(who.get('id')) is int and who['id'] == prior['id'] and isinstance(who.get('login'), str) and who['login'].lower() == prior['login'].lower(), 'Requester identity mismatch')
    for dest in set(cfg['routes'].values()):
        out.check_private(cfg, dest)
    path = root/'guard-policy.json'
    existing = present(path) or present(root/'guard.key') or prior.get('fortified')
    key = guard.key_at(root, create=not existing)
    if existing:
        old = guard.open_seal(key, 'policy', sealed_read(path))
        out.need(old['id'] == prior['id'] and old['login'] == prior['login'].lower(), 'Prior guard identity mismatch')
        if prior.get('fortified') is True and old == guard.policy(prior, cfg['routes']):
            return prior
    auth = dict(prior, fortified=True, enabled_at=time.time())
    # A partially published policy holds rather than falling back to legacy mode.
    out.save(path, guard.seal(key, 'policy', guard.policy(auth, cfg['routes'])), create=not existing)
    out.save(root/'live.json', auth)
    return auth


def sessions(root, cfg, dest):
    found = []
    for folder in out.rootdir(root / 'sessions').iterdir():
        if not re.fullmatch(r'[0-9a-f]{32}', folder.name):
            continue
        try:
            out.private(folder, True)
            v = out.read(folder / 'state.json')
            if v.get('session') != folder.name or cfg['routes'].get(v.get('route')) != dest:
                continue
            found.append((folder, v))
        except (OSError, ValueError, KeyError):
            continue
    return found


def response(root, cfg, dest, c):
    result = dict(schema='itr.live.v1', request=c['id'], destination=dest, observed_at=stamp(time.time()))
    match = GRAMMAR.fullmatch(c['body'])
    records = sessions(root, cfg, dest)
    if match[1] == 'list':
        items = [dict(session=v['session'], project=v['route'], status=v['status'], exit=v.get('exit')) for _, v in records]
        result.update(status='LIST', count=len(items), sessions=sorted(items, key=lambda x: x['session'])[:128], truncated=len(items)>128)
        return result
    selected = [(p, v) for p, v in records if v['session'] == match[2]]
    if len(selected) != 1:
        return dict(result, status='SESSION_UNAVAILABLE')
    folder, meta = selected[0]
    result.update(session=meta['session'], project=meta['route'], capture_status=meta['status'], exit=meta.get('exit'), started_at=meta.get('started_at'), capture_pid=meta.get('capture_pid'))
    if meta.get('reason') == 'SENSITIVE_PATTERN' or (meta.get('adapter') == 'terminal-v1' and (meta['status'] == 'HELD' or meta.get('destination') != dest)):
        return dict(result, status='BLOCKED')
    try:
        fd = os.open(folder / 'capture.log', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            s = os.fstat(f.fileno())
            out.need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077, 'Unsafe capture')
            data = f.read(out.LIMIT + 1)
    except (OSError, ValueError):
        return dict(result, status='CAPTURE_UNAVAILABLE')
    if len(data) > out.LIMIT or itr_security.screen(io.BytesIO(data)):
        return dict(result, status='BLOCKED')
    tail = data[-TAIL:].decode('utf-8', errors='replace')
    return dict(result, status='SNAPSHOT', observed_bytes=len(data), prefix_sha256=out.digest(data), tail_truncated=len(data)>TAIL, capture_mtime=stamp(s.st_mtime), tail=tail)


def handle(root, cfg, dest, c, guard_key=None):
    # Persist a request-specific response before enqueue. Reconciliation uses those exact bytes.
    requests = out.rootdir(root / 'live-requests')
    key = out.digest(json.dumps([dest, c['id']]).encode())
    path = requests / (key + '.json')
    claim = requests / (key + '.claim')
    if present(path):
        saved = out.read(path)
        out.need(saved['request'] == c['id'] and saved['destination'] == dest, 'Request identity mismatch')
        if guard_key is not None:
            with path.open('rb') as stream:
                raw = stream.read(out.LIMIT + 1)
            out.need(len(raw) <= out.LIMIT and raw == guard.canonical(saved), 'Response serialization mismatch')
            expected = guard.response_claim(c, dest, raw)
            out.need(guard.open_seal(guard_key, 'response', sealed_read(claim)) == expected, 'Request or response binding mismatch')
    else:
        out.need(not present(claim), 'Response missing from retained claim; no replay')
        saved = response(root, cfg, dest, c)
        if guard_key is not None:
            # Claim first. A crash before response publication holds, never takes a new snapshot.
            out.save(claim, guard.seal(guard_key, 'response', guard.response_claim(c, dest, guard.canonical(saved))), create=True)
        out.save(path, saved, create=True)
    route = next(k for k,v in cfg['routes'].items() if v == dest)
    with out.lock(root, 'submit.lock'):
        return out.enqueue(root, cfg, route, path)


def poll(root, cfg, now=None):
    now = time.time() if now is None else now
    with out.lock(root, 'live.lock'):
        path = root / 'live.json'
        if not path.exists():
            return {}
        auth = out.read(path)
        if auth.get('enabled') is not True:
            return {}
        key = guarded_key(root, cfg, auth)
        cooldown = root / 'live-cooldown.json'
        waits = out.read(cooldown) if cooldown.exists() else {}
        result = {}
        for dest in sorted(set(cfg['routes'].values())):
            if now < waits.get(dest, 0):
                continue
            try:
                repo, issue = out.check_private(cfg, dest)
                endpoint = 'repos/' + repo + '/issues/' + issue + '/comments?per_page=100&since=' + stamp(now-TTL)
                pages = json.loads(out.run([cfg['gh'], 'api', '--hostname', 'github.com', '--paginate', '--slurp', endpoint], timeout=60))
                out.need(isinstance(pages,list) and all(isinstance(p,list) for p in pages), 'Invalid request pages')
                out.need(len(pages) <= 16 and sum(len(p) for p in pages) <= 1600, 'request page budget exceeded')
                count = 0
                for c in (c for page in pages for c in page):
                    if valid(c, auth, dest, now):
                        if key is None:
                            handle(root, cfg, dest, c)
                        else:
                            handle(root, cfg, dest, c, guard_key=key)
                        count += 1
                result[dest] = count
                waits[dest] = now + 60
            except Exception as exc:
                result[dest] = 'HELD:' + type(exc).__name__
                waits[dest] = now + 300
            out.save(cooldown, waits)
        return result


def main(argv):
    os.umask(0o077)
    p = argparse.ArgumentParser(prog='itr live')
    p.add_argument('--root', type=Path, default=Path.home()/'.itr/outbox')
    sub = p.add_subparsers(dest='action', required=True)
    e = sub.add_parser('enable'); e.add_argument('--consent', action='store_true')
    f = sub.add_parser('fortify'); f.add_argument('--consent', action='store_true')
    sub.add_parser('disable'); sub.add_parser('status')
    args = p.parse_args(argv)
    root = out.rootdir(args.root); cfg = out.read(root/'config.json'); path = root/'live.json'
    with out.lock(root, 'live.lock'):
        prior = out.read(path) if path.exists() else {}
        if args.action == 'enable':
            out.need(args.consent, 'Explicit live snapshot consent required')
            who = json.loads(out.run([cfg['gh'], 'api', '--hostname', 'github.com', 'user']))
            out.need(type(who.get('id')) is int and who['id'] > 0 and isinstance(who.get('login'),str) and who['login'], 'GitHub requester identity unavailable')
            out.need(not prior or (prior['id'],prior['login'].lower()) == (who['id'],who['login'].lower()), 'Existing requester differs')
            if prior.get('enabled') is not True:
                out.save(path,dict(enabled=True,id=who['id'],login=who['login'],enabled_at=time.time(),fortified=bool(prior.get('fortified'))))
        elif args.action == 'fortify':
            fortify(root, cfg, prior, args.consent)
        elif args.action == 'disable':
            if prior: out.save(path,dict(prior,enabled=False))
        print(json.dumps(out.read(path) if path.exists() else {'enabled':False},sort_keys=True))
    return 0
