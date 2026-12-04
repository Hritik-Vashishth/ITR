#!/usr/bin/env python3
"""ITR: explicit, verified relay of reviewed text to private GitHub issues."""
import argparse
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys
from itr_security import screen, check_allowlist
from itr_crypto import authenticated_envelope, authenticated_unpack, keygen, load_key

def gh(*args, payload=None):
    result = subprocess.run(
        ['gh', *args], input=payload, text=True, capture_output=True,
        check=True, timeout=30,
    )
    return result.stdout

def digest(data):
    return hashlib.sha256(data).hexdigest()

def envelope(data):
    # Base64 preserves exact bytes across Markdown and JSON transport.
    return 'ITR/1\nSHA256: '+digest(data)+'\nBASE64: '+base64.b64encode(data).decode('ascii')

def unpack(body):
    version, sha, encoded = body.split('\n')
    if version != 'ITR/1' or not sha.startswith('SHA256: ') or not encoded.startswith('BASE64: '):
        raise ValueError('invalid envelope')
    data = base64.b64decode(encoded[8:], validate=True)
    if digest(data) != sha[8:]:
        raise ValueError('hash mismatch')
    return data

def destination(repo, issue):
    if (
        not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+', repo)
        or repo.split('/')[1] in {'.', '..'}
        or issue < 1
    ):
        raise ValueError('invalid destination')
    meta = json.loads(gh('api', '--hostname', 'github.com', 'repos/'+repo))
    if (
        meta.get('private') is not True
        or meta.get('visibility') != 'private'
        or meta.get('full_name', '').lower() != repo.lower()
    ):
        raise ValueError('destination must be the specified private repository')
    return f'repos/{repo}/issues/{issue}/comments'

def send(repo, issue, data, *, allowed=(), key=None):
    if len(data) > 40000:
        raise ValueError('report exceeds 40,000 bytes; split manually')
    data.decode('utf-8')
    screen(data)
    check_allowlist(repo, issue, allowed)
    endpoint = destination(repo, issue)
    body = envelope(data) if key is None else authenticated_envelope(data, key)
    try:
        result = json.loads(gh(
            'api', '--hostname', 'github.com', endpoint, '--method', 'POST',
            '--input', '-', payload=json.dumps({'body': body}),
        ))
        cid = result['id']
        if type(cid) is not int or cid < 1:
            raise ValueError('invalid comment ID')
    except (subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        raise ValueError('delivery unconfirmed; inspect the issue before retrying') from exc
    print('Posted comment ID:', cid, flush=True)
    remote = json.loads(gh('api','--hostname','github.com',f'repos/{repo}/issues/comments/{cid}'))
    expected_issue = f'https://api.github.com/repos/{repo}/issues/{issue}'
    if (remote.get('id') != cid or
            str(remote.get('issue_url', '')).lower() != expected_issue.lower() or
            remote.get('body') != body or (unpack(remote['body']) if key is None else authenticated_unpack(remote['body'], key)) != data):
        raise ValueError('remote readback mismatch')
    destination(repo, issue)  # Detect a visibility change; cannot undo disclosure.
    print('VERIFIED SHA256:', digest(data))
    if key is not None:
        print('HMAC-SHA256: VERIFIED')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)

    delivery = commands.add_parser('send', help='post to an explicitly private issue')
    delivery.add_argument('file', type=pathlib.Path)
    delivery.add_argument('--repo', required=True)
    delivery.add_argument('--issue', required=True, type=int)
    delivery.add_argument('--allow', action='append', required=True, metavar='OWNER/REPO#ISSUE',
                          help='explicit permitted destination; quote the value')
    commands.add_parser('scan', help='screen UTF-8 report locally').add_argument('file', type=pathlib.Path)
    delivery.add_argument(
        '--reviewed', action='store_true', required=True,
        help='confirm the report contains no secrets or sensitive data',
    )
    commands.add_parser('pack', help='write an envelope to stdout').add_argument(
        'file', type=pathlib.Path,
    )
    commands.add_parser('verify', help='check an envelope digest').add_argument(
        'file', type=pathlib.Path,
    )

    for name in ('send', 'pack', 'verify'):
        commands.choices[name].add_argument('--key-file', type=pathlib.Path)
    commands.add_parser('keygen', help='create an owner-only random key').add_argument('file', type=pathlib.Path)
    args = parser.parse_args()
    try:
        key = load_key(args.key_file) if getattr(args, 'key_file', None) else None
        if args.action == 'keygen':
            keygen(args.file)
            print('Authentication key created; keep it private')
        elif args.action == 'send':
            with args.file.open('rb') as source:
                data = source.read(40001)
            send(args.repo, args.issue, data, allowed=args.allow, key=key)
        elif args.action == 'scan':
            with args.file.open('rb') as source:
                data = source.read(40001)
            if len(data) > 40000:
                raise ValueError('report exceeds 40,000 bytes')
            screen(data)
            print('SCREEN PASS: known patterns only; human review still required')
        elif args.action == 'pack':
            data = args.file.read_bytes()
            print(envelope(data) if key is None else authenticated_envelope(data, key))
        else:
            body = args.file.read_bytes().decode('ascii').removesuffix('\r\n')
            body = body.removesuffix('\n').replace('\r\n', '\n')
            print('VERIFIED SHA256:', digest(unpack(body) if key is None else authenticated_unpack(body, key)))
            if key is not None:
                print('HMAC-SHA256: VERIFIED')
    except subprocess.SubprocessError:
        print('ITR failed: GitHub request failed or timed out', file=sys.stderr)
        return 1
    except UnicodeError:
        print('ITR failed: expected valid text encoding', file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print('ITR failed:', exc, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
