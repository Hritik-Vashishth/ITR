"""Explicit terminal adapter CLI, with project-bound shell batches."""
import argparse
import math
import os
from pathlib import Path
import itr_activate
import itr_session
import itr_outbox as out
import itr_terminal as terminal
import itr_live


def main(argv):
    os.umask(0o077)
    p = argparse.ArgumentParser(prog='itr terminal')
    p.add_argument('--root', type=Path, default=Path.home()/'.itr/outbox')
    p.add_argument('--project')
    p.add_argument('--script', type=Path)
    p.add_argument('--shell', default='/bin/sh', choices=['/bin/sh','/bin/bash','/bin/zsh'])
    p.add_argument('--rss-limit', type=int, help='sampled same-group RSS bytes (not a sandbox)')
    p.add_argument('--cgroup-root', type=Path, help='existing private Linux cgroup-v2 delegation; strict mode fails closed if unavailable')
    p.add_argument('--hard-memory-limit', type=int, help='cgroup charged bytes including descendants; requires --cgroup-root')
    p.add_argument('--pids-limit', type=int, default=128, help='strict cgroup process/thread ceiling')
    p.add_argument('--timeout', type=float, default=terminal.DEFAULT_TIMEOUT)
    p.add_argument('command', nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    out.need(bool(args.script) != bool(command), 'Choose one explicit script or command')
    out.need(math.isfinite(args.timeout) and 0 < args.timeout <= 86400, 'Timeout outside admission policy')
    root = out.rootdir(args.root); cfg = out.read(root/'config.json')
    if (root/'live.json').exists():
        itr_live.guarded_key(root, cfg, out.read(root/'live.json'))
    route = itr_activate.select_route(cfg, Path.cwd(), args.project, itr_session.route_for)
    if args.script:
        with terminal.script_command(args.script, args.shell) as command:
            return itr_session.capture(root,cfg,route,command,bounded=True,timeout=args.timeout,rss_limit=args.rss_limit,cgroup_root=args.cgroup_root,hard_memory_limit=args.hard_memory_limit,pids_limit=args.pids_limit)
    return itr_session.capture(root,cfg,route,command,bounded=True,timeout=args.timeout,rss_limit=args.rss_limit,cgroup_root=args.cgroup_root,hard_memory_limit=args.hard_memory_limit,pids_limit=args.pids_limit)
