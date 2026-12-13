#!/usr/bin/env python3
"""ITR: inspectable, verified modular relay."""
import argparse
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import itr_v2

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

def send(repo, issue, data):
    import io
    return itr_v2.send_stream(repo, issue, io.BytesIO(data))

def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'terminal':
        try:
            import itr_terminal_cli
            return itr_terminal_cli.main(sys.argv[2:])
        except (ImportError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            print('ITR terminal held:', exc, file=sys.stderr)
            return 1
    if len(sys.argv) > 1 and sys.argv[1] in ('activate', 'Enable_ITR'):
        try:
            import itr_activate
            return itr_activate.main(sys.argv[2:])
        except (ImportError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            print('ITR activation held:', exc, file=sys.stderr)
            return 1
    if len(sys.argv) > 1 and sys.argv[1] == 'live':
        try:
            import itr_live
            return itr_live.main(sys.argv[2:])
        except (ImportError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            print('ITR live held:', exc, file=sys.stderr)
            return 1
    if len(sys.argv) > 1 and sys.argv[1] in ('active', 'session'):
        try:
            import itr_session
            args = sys.argv[2:] if sys.argv[1] == 'session' else (['run'] + sys.argv[2:] if len(sys.argv) > 2 else ['status'])
            return itr_session.main(args)
        except (ImportError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            print('ITR session held:', exc, file=sys.stderr)
            return 1
    if len(sys.argv)>1 and sys.argv[1]=='watch':
        try:
            import itr_watch
            return itr_watch.main(sys.argv[2:])
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            print('ITR watch failed:', exc, file=sys.stderr)
            return 1
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('terminal', help='capture an explicit bounded command or native shell script')
    commands.add_parser('activate', help='enter an explicit project-aware command console')
    commands.add_parser('live', help='authorize and inspect scoped live session requests')
    commands.add_parser('active', help='capture a designated command and auto-route its evidence')
    commands.add_parser('session', help='configure and inspect the persistent session relay')

    delivery = commands.add_parser('send', help='post to an explicitly private issue')
    delivery.add_argument('file', nargs='?', type=pathlib.Path)
    delivery.add_argument('--last', action='store_true', help='send the latest completed capture')
    delivery.add_argument('--directory', default='~/.itr')
    delivery.add_argument('--repo', required=True)
    delivery.add_argument('--issue', required=True, type=int)
    delivery.add_argument(
        '--reviewed', action='store_true', required=True,
        help='confirm the report contains no secrets or sensitive data',
    )
    recovery = commands.add_parser('recover', help='journaled private delivery')
    recovery.add_argument('file', type=pathlib.Path)
    recovery.add_argument('--repo', required=True)
    recovery.add_argument('--issue', required=True, type=int)
    recovery.add_argument('--directory', default='~/.itr/recovery')
    recovery.add_argument('--reviewed', action='store_true', required=True)
    recovery.add_argument('--resume', action='store_true')
    recovery.add_argument('--screen', action='store_true')
    recovery.add_argument('--remote-claim', action='store_true')
    recovery.add_argument('--expected-sha256')
    relay = commands.add_parser('relay', help='relay between explicit adapters')
    relay.add_argument('--source', required=True)
    relay.add_argument('--destination', required=True)
    relay.add_argument('--reviewed', action='store_true')
    relay.add_argument('--resume', action='store_true')
    relay.add_argument('--remote-claim', action='store_true')
    relay.add_argument('--expected-sha256')
    relay.add_argument('--directory', default='~/.itr/recovery')
    for action in ('authenticate', 'verify-auth'):
        auth = commands.add_parser(action, help='detached shared-key receipt authentication')
        auth.add_argument('--repo', required=True)
        auth.add_argument('--issue', required=True, type=int)
        auth.add_argument('--comment', required=True, type=int)
        auth.add_argument('--key-file', required=True)
        if action == 'verify-auth':
            auth.add_argument('--tag', required=True)
    commands.add_parser('pack', help='write an envelope to stdout').add_argument(
        'file', type=pathlib.Path,
    )
    commands.add_parser('verify', help='check an envelope digest').add_argument(
        'file', type=pathlib.Path,
    )

    run = commands.add_parser('run', help='capture command output and exit status locally')
    run.add_argument('--directory', default='~/.itr')
    run.add_argument('command', nargs=argparse.REMAINDER)
    ingest = commands.add_parser('ingest', help='capture exported text or bytes from stdin')
    ingest.add_argument('--directory', default='~/.itr')
    last = commands.add_parser('last', help='show the latest completed capture path')
    last.add_argument('--directory', default='~/.itr')
    receive = commands.add_parser('fetch', help='retrieve and verify a receipt or v1 comment')
    receive.add_argument('--repo', required=True)
    receive.add_argument('--issue', type=int, required=True)
    receive.add_argument('--comment', type=int, required=True)
    receive.add_argument('--key-file')
    receive.add_argument('--tag')
    args = parser.parse_args()
    try:
        if args.action == 'send':
            if (args.file is None) == (not args.last):
                raise ValueError('choose exactly one file or --last')
            path = itr_v2.last_path(args.directory) if args.last else args.file
            with path.open('rb') as source:
                itr_v2.send_stream(args.repo, args.issue, source)
        elif args.action == 'recover':
            import itr_recovery
            itr_recovery.deliver(args.repo, args.issue, args.file, args.directory, args.resume, screen=args.screen, remote_claim=args.remote_claim, expected_sha256=args.expected_sha256)
        elif args.action == 'relay':
            import itr_adapters
            itr_adapters.relay(args.source, args.destination, sys.stdin.buffer,
                reviewed=args.reviewed, resume=args.resume, remote_claim=args.remote_claim,
                expected_sha256=args.expected_sha256, directory=args.directory)
        elif args.action in ('authenticate', 'verify-auth'):
            import itr_security
            destination(args.repo, args.issue)
            receipt = itr_v2.decode(itr_v2.read(args.repo, args.issue, args.comment), "RECEIPT")
            key = itr_security.read_key(args.key_file)
            if args.action == 'authenticate':
                print(itr_security.authenticate(args.repo, args.issue, args.comment, receipt, key))
            else:
                itr_security.verify(args.repo, args.issue, args.comment, receipt, key, args.tag)
                print("RECEIPT AUTHENTICATION PASS")
        elif args.action == 'run':
            command = args.command
            if command and command[0] == '--':
                command = command[1:]
            return itr_v2.capture(command, args.directory)
        elif args.action == 'ingest':
            itr_v2.ingest(sys.stdin.buffer, args.directory)
        elif args.action == 'last':
            print(itr_v2.last_path(args.directory))
        elif args.action == 'fetch':
            if bool(args.key_file) != bool(args.tag):
                raise ValueError("authenticated fetch requires both --key-file and --tag")
            check = None
            if args.key_file:
                import itr_security
                key = itr_security.read_key(args.key_file)
                def check(receipt):
                    itr_security.verify(args.repo, args.issue, args.comment, receipt, key, args.tag)
            itr_v2.retrieve(args.repo, args.issue, args.comment, sys.stdout.buffer, receipt_check=check)
        elif args.action == 'pack':
            print(envelope(args.file.read_bytes()))
        else:
            body = args.file.read_bytes().decode('ascii').removesuffix('\r\n')
            body = body.removesuffix('\n').replace('\r\n', '\n')
            print('VERIFIED SHA256:', digest(unpack(body)))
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
