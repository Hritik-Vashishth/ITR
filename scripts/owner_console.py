#!/usr/bin/env python3
"""Opt-in owner console over the qualified owner-relay-2 transport.
No AI dependency, terminal-history access or remote execution.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time

PIN = "e4b4c68e82fc63a6b1668466f47e62bab110c12d5c8fef2333893423856add59"
MARK = "# ITR_OWNER_CONSOLE_1_MANAGED"
VERSION = "owner-console-1"


def checked_runner(path):
    p = Path(path).resolve(strict=True)
    if p.name != "run" or p.parent.name != "owner-relay-2":
        raise ValueError("unexpected runtime path")
    if hashlib.sha256((p.parent / "relay.pyz").read_bytes()).hexdigest() != PIN:
        raise ValueError("owner transport archive pin mismatch")
    if subprocess.check_output([str(p), "version"], text=True, timeout=10).strip() != "owner-relay-2":
        raise ValueError("incompatible owner transport")
    return str(p)


def run_status(runner):
    return subprocess.check_output([runner, "status"], text=True, timeout=15).strip()


def atomic(path, data, mode):
    fd, tmp = tempfile.mkstemp(prefix=".itr-write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def install(runner, home, source, python):
    runner = checked_runner(runner)
    home = Path(home).resolve()
    root = home / ".itr" / VERSION
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise ValueError("unsafe console directory")
    target = root / "console.py"
    if target.is_symlink() or (target.exists() and target.read_bytes() != source):
        raise ValueError("existing console differs; no overwrite")
    rc = home / ".zshrc"
    if rc.is_symlink() or (rc.exists() and not stat.S_ISREG(rc.stat().st_mode)):
        raise ValueError("unsafe zsh startup file")
    old = rc.read_bytes() if rc.exists() else b""
    block = ("\n" + MARK + "\n"
             "unalias itr 2>/dev/null || true\n"
             "function itr() { command " + shlex.quote(python) + " -I -B "
             + shlex.quote(str(target)) + " dispatch " + shlex.quote(runner)
             + ' "$@"; }\n').encode()
    if MARK.encode() in old:
        if not old.endswith(block):
            raise ValueError("managed hook differs or is not last; no overwrite")
        if not target.exists():
            atomic(target, source, 0o600)
        return None
    if not target.exists():
        atomic(target, source, 0o600)
    fd, backup = tempfile.mkstemp(prefix="zshrc-backup-", dir=root)
    with os.fdopen(fd, "wb") as stream:
        stream.write(old)
        stream.flush()
        os.fsync(stream.fileno())
    mode = stat.S_IMODE(rc.stat().st_mode) if rc.exists() else 0o600
    atomic(rc, old + block, mode)
    return backup


def ready(status):
    return status.startswith(("CONNECTED |", "LOCAL READY |")) and "checking native transport" not in status


def console(runner, reader=input, writer=print, capture=None):
    """Each command entered here is explicitly designated for local output capture."""
    if capture is None:
        def capture(line):
            return subprocess.call([runner, "capture", "--", "/bin/zsh", "-f", "-c", line])
    writer("ITR capture console: commands are locally executed, their bounded screened output is eligible for snapshots.")
    writer("Never enter credentials or sensitive/customer-data commands here. :status, cd PATH, :begin/:end, itr off / exit.")
    while True:
        try:
            line = reader("itr> ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        if not line:
            continue
        if line in ("exit", ":exit", "itr off"):
            return
        if line == ":status":
            writer(run_status(runner))
            continue
        if line == "cd" or line.startswith("cd "):
            try:
                args = shlex.split(line)
                if len(args) > 2:
                    raise ValueError("cd expects one literal path")
                os.chdir(Path(args[1]).expanduser() if len(args) == 2 else Path.home())
                writer(str(Path.cwd()))
            except (OSError, ValueError) as exc:
                writer("ITR: " + str(exc))
            continue
        if line == ":begin":
            lines = []
            try:
                while (part := reader("... ")) != ":end":
                    lines.append(part)
            except (EOFError, KeyboardInterrupt):
                writer("Cancelled")
                continue
            line = "\n".join(lines)
        if not ready(run_status(runner)):
            writer("HELD: capture session no longer ready; exit and re-enable")
            return
        if line:
            writer("Exit: " + str(capture(line)))


def start(runner):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("explicit Terminal consent is required")
    if not run_status(runner).startswith("OFF |"):
        raise ValueError("another listener may be active; stop it before opening a new console")
    child = subprocess.Popen([runner, "on", "--session"])
    def halt(_sig, _frame):
        raise KeyboardInterrupt
    old = signal.signal(signal.SIGHUP, halt)
    owned_ready = False
    try:
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise ValueError("listener exited before readiness")
            current = run_status(runner)
            if ready(current) and child.poll() is None:
                owned_ready = True
                print(current, flush=True)
                console(runner)
                return
            time.sleep(.3)
        raise ValueError("listener readiness timed out")
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGHUP, old)
        # A session started here is explicitly owned by this console. Revoke before waiting.
        stopped = 0
        if owned_ready or child.poll() is None:
            # Do not stop a pre-existing listener if our startup process already failed.
            stopped = subprocess.call([runner, "off"])
        try:
            child.wait(timeout=40)
        except subprocess.TimeoutExpired:
            raise RuntimeError("listener exit unconfirmed; inspect status")
        if stopped != 0:
            raise RuntimeError("OFF unconfirmed; inspect status")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    a = sub.add_parser("install")
    a.add_argument("runner")
    a = sub.add_parser("dispatch")
    a.add_argument("runner")
    a.add_argument("args", nargs=argparse.REMAINDER)
    args = p.parse_args()
    try:
        if args.mode == "install":
            home = Path(os.environ.get("ZDOTDIR") or str(Path.home())).expanduser()
            if home.resolve() != Path.home().resolve():
                raise ValueError("nondefault ZDOTDIR requires explicit owner integration")
            backup = install(args.runner, home, Path(__file__).read_bytes(), str(Path(sys.executable).resolve()))
            print("ITR owner console installed. Open a fresh Terminal. Backup:", backup or "unchanged")
            return 0
        runner = checked_runner(args.runner)
        if args.args == ["on"]:
            start(runner)
            return 0
        return subprocess.call([runner, *args.args])
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print("HELD: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
