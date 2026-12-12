"""Explicit project-aware command console. Does not attach to existing shells."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys


class ActivationError(ValueError):
    pass


def checkout(cwd):
    env = dict(os.environ, LC_ALL='C')
    p = subprocess.run(['git', '-C', str(cwd), 'rev-parse', '--is-inside-work-tree'],
                       capture_output=True, text=True, timeout=10, env=env)
    if p.returncode == 0 and p.stdout.strip() == 'true':
        return True
    if p.returncode == 128 and 'not a git repository' in p.stderr:
        return False
    raise ActivationError('Cannot establish current Git checkout identity')


def select_route(cfg, cwd, explicit, route_for):
    if checkout(cwd):
        route = route_for(cfg, cwd)
        if explicit is not None and cfg['routes'].get(explicit) != cfg['routes'][route]:
            raise ActivationError('Selected project conflicts with current Git origin; use :auto or :project')
        return route
    if explicit is None:
        raise ActivationError('Outside an authorized Git checkout: cd into a project or use :project NAME')
    return route_for(cfg, cwd, explicit)


def console(cfg, route_for, capture, shell, explicit=None, read=input, write=print):
    """One command at a time. Only child stdout/stderr is captured, not input."""
    write('ITR ACTIVE — designated research commands only. :help for controls, Disable_ITR to leave.')
    write('Commands run in independent noninteractive shells; cd and project selection persist here.')
    while True:
        try:
            line = read('itr> ').strip()
        except (EOFError, KeyboardInterrupt):
            write('ITR inactive; queued evidence retained.')
            return 0
        if not line:
            continue
        if line in ('Disable_ITR', ':exit', 'exit'):
            write('ITR inactive; queued evidence retained.')
            return 0
        if line == ':help':
            write('cd PATH | :project NAME | :auto | :begin (finish with :end) | :status | Disable_ITR')
            continue
        if line == ':status':
            try:
                write('Route: ' + select_route(cfg, Path.cwd(), explicit, route_for))
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                write('ITR held: ' + str(exc))
            continue
        if line == ':auto':
            explicit = None
            continue
        if line.startswith(':project '):
            name = line.split(maxsplit=1)[1]
            if name not in cfg['routes']:
                write('ITR held: unregistered project')
            else:
                explicit = name
            continue
        if line == ':begin':
            lines = []
            try:
                while True:
                    part = read('... ')
                    if part == ':end':
                        break
                    lines.append(part)
            except (EOFError, KeyboardInterrupt):
                write('ITR multiline command cancelled; nothing executed.')
                continue
            line = '\n'.join(lines)
            if not line.strip():
                continue
        elif line == 'cd' or line.startswith('cd '):
            try:
                parts = shlex.split(line)
                if len(parts) > 2:
                    raise ActivationError('Use cd with one literal path; quote spaces')
                target = Path(parts[1]).expanduser() if len(parts) == 2 else Path.home()
                os.chdir(target)
                explicit = None
                write(str(Path.cwd()))
            except (ValueError, OSError) as exc:
                write('ITR held: ' + str(exc))
            continue
        try:
            route = select_route(cfg, Path.cwd(), explicit, route_for)
            write('ITR project: ' + route)
            rc = capture(route, [shell, '-c', line])
            write('Command exit: ' + str(rc))
        except KeyboardInterrupt:
            write('Command interrupted; retained evidence remains local.')
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            write('ITR held: ' + str(exc))


def main(argv):
    import itr_outbox as out
    import itr_session as session
    os.umask(0o077)
    p = argparse.ArgumentParser(prog='Enable_ITR', description=__doc__)
    p.add_argument('--root', type=Path, default=Path.home()/'.itr/outbox')
    p.add_argument('--project')
    p.add_argument('command', nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    root = out.rootdir(args.root)
    cfg = out.read(root/'config.json')
    shell = os.environ.get('SHELL', '/bin/sh')
    if not os.path.isabs(shell) or not os.access(shell, os.X_OK):
        raise ActivationError('Local shell executable unavailable')
    if args.project is not None and args.project not in cfg['routes']:
        raise ActivationError('Unregistered project')
    def capture(route, command):
        return session.capture(root, cfg, route, command)
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if command:
        return capture(select_route(cfg, Path.cwd(), args.project, session.route_for), command)
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ActivationError('Interactive activation needs a Terminal; pass -- COMMAND for noninteractive use')
    return console(cfg, session.route_for, capture, shell, args.project)
