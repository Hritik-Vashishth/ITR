#!/usr/bin/env python3
"""Native zsh owner overlay for the verified owner-relay-2 transport."""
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
MARK = "# ITR_OWNER_NATIVE_1_MANAGED"
VERSION = "owner-native-1"

HOOK = r'''
# Native shell stays available; capture only via explicit itr capture/run.
typeset -g _itr_native_pid='' _itr_native_prefix='%F{green}{ITR:ON}%f '
_itr_native_refresh() {
  [[ "$PROMPT" == "$_itr_native_prefix"* ]] && PROMPT=${PROMPT#"$_itr_native_prefix"}
  if [[ -n "$_itr_native_pid" ]] && kill -0 "$_itr_native_pid" 2>/dev/null; then
    local state
    state=$("$_itr_native_runner" status 2>/dev/null) || state=''
    [[ "$state" == 'CONNECTED |'* ]] && PROMPT="$_itr_native_prefix$PROMPT"
  fi
  return 0
}
_itr_native_exit() {
  if [[ -n "$_itr_native_pid" ]] && kill -0 "$_itr_native_pid" 2>/dev/null; then
    "$_itr_native_runner" off >/dev/null 2>&1
  fi
  return 0
}
unalias itr 2>/dev/null || true
function itr() {
  case "$1" in
    on)
      if [[ "$#" == 2 && "$2" == --console ]]; then
        command "$_itr_native_python" -I -B "$HOME/.itr/owner-console-1/console.py" dispatch "$_itr_native_runner" on
        return $?
      elif [[ "$#" != 1 ]]; then
        "$_itr_native_runner" "$@"
        return $?
      fi
      if [[ -n "$_itr_native_pid" ]] && kill -0 "$_itr_native_pid" 2>/dev/null; then
        "$_itr_native_runner" status; _itr_native_refresh; return
      fi
      local state i
      state=$("$_itr_native_runner" status) || return 1
      if [[ "$state" != 'OFF |'* ]]; then
        print -u2 'HELD: another listener is active; use its owning terminal or itr off'
        return 1
      fi
      command "$_itr_native_python" -I -B "$_itr_native_script" supervise "$_itr_native_runner" "$$" </dev/tty >>"$_itr_native_log" 2>&1 &!
      _itr_native_pid=$!
      for i in {1..100}; do
        kill -0 "$_itr_native_pid" 2>/dev/null || break
        state=$("$_itr_native_runner" status 2>/dev/null) || state=''
        if [[ "$state" == 'CONNECTED |'* ]]; then
          _itr_native_refresh
          print -r -- "$state"
          return 0
        elif [[ "$state" == 'LOCAL READY | transport offline/'* ]]; then
          print -r -- "$state"
          return 0
        fi
        sleep .25
      done
      print -u2 'HELD: listener readiness not confirmed; see itr status'
      if [[ -n "$_itr_native_pid" ]] && kill -0 "$_itr_native_pid" 2>/dev/null; then
        kill -TERM "$_itr_native_pid" 2>/dev/null
      fi
      _itr_native_pid=''
      return 1
      ;;
    off)
      "$_itr_native_runner" off || return $?
      _itr_native_pid=''
      _itr_native_refresh
      ;;
    run|c)
      shift
      [[ "$1" == -- ]] && shift
      "$_itr_native_runner" capture -- "$@"
      ;;
    *) "$_itr_native_runner" "$@" ;;
  esac
}
autoload -Uz add-zsh-hook
add-zsh-hook precmd _itr_native_refresh
add-zsh-hook zshexit _itr_native_exit
'''


def checked_runner(path):
    p = Path(path).resolve(strict=True)
    if p.name != "run" or p.parent.name != "owner-relay-2":
        raise ValueError("unexpected transport path")
    if hashlib.sha256((p.parent / "relay.pyz").read_bytes()).hexdigest() != PIN:
        raise ValueError("transport archive pin mismatch")
    if subprocess.check_output([str(p), "version"], text=True, timeout=10).strip() != "owner-relay-2":
        raise ValueError("incompatible transport")
    return str(p)


def status(runner):
    return subprocess.check_output([runner, "status"], text=True, timeout=15).strip()


def atomic(path, data, mode):
    fd, tmp = tempfile.mkstemp(prefix=".itr-write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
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
        raise ValueError("unsafe native overlay directory")
    script, hook, log = (root / name for name in ("native.py", "native.zsh", "supervisor.log"))
    vars_ = {"_itr_native_runner": runner, "_itr_native_python": python,
             "_itr_native_script": str(script), "_itr_native_log": str(log)}
    hook_data = ("\n".join("typeset -g " + k + "=" + shlex.quote(v) for k, v in vars_.items()) + "\n" + HOOK).encode()
    for path, data in ((script, source), (hook, hook_data)):
        if path.is_symlink() or (path.exists() and path.read_bytes() != data):
            raise ValueError("existing native overlay differs")
    if log.is_symlink() or (log.exists() and (not stat.S_ISREG(log.stat().st_mode) or log.stat().st_uid != os.getuid() or log.stat().st_mode & 0o077)):
        raise ValueError("unsafe supervisor log")
    rc = home / ".zshrc"
    if rc.is_symlink() or (rc.exists() and not stat.S_ISREG(rc.stat().st_mode)):
        raise ValueError("unsafe zsh startup file")
    old = rc.read_bytes() if rc.exists() else b""
    block = ("\n" + MARK + "\nsource " + shlex.quote(str(hook)) + "\n").encode()
    if MARK.encode() in old and not old.endswith(block):
        raise ValueError("different or displaced managed hook")
    for path, data in ((script, source), (hook, hook_data), (log, b"")):
        if not path.exists():
            atomic(path, data, 0o600)
    if old.endswith(block):
        return None
    fd, backup = tempfile.mkstemp(prefix="zshrc-backup-", dir=root)
    with os.fdopen(fd, "wb") as f:
        f.write(old)
        f.flush()
        os.fsync(f.fileno())
    atomic(rc, old + block, stat.S_IMODE(rc.stat().st_mode) if rc.exists() else 0o600)
    return backup


def supervise(runner, parent):
    if parent != os.getppid() or not sys.stdin.isatty():
        raise ValueError("native supervisor requires its owning Terminal shell")
    if not status(runner).startswith("OFF |"):
        raise ValueError("another service may be active")
    stopping = False
    def halt(_sig, _frame):
        nonlocal stopping
        stopping = True
    handlers = {s: signal.signal(s, halt) for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)}
    child = None
    try:
        child = subprocess.Popen([runner, "on", "--session"])
        while not stopping and os.getppid() == parent and child.poll() is None:
            time.sleep(.25)
    finally:
        if child is not None and child.poll() is None:
            # Only stop the worker launched by this supervisor, not a separate listener.
            child.terminate()
            try:
                child.wait(timeout=40)
            except subprocess.TimeoutExpired:
                raise RuntimeError("worker exit unconfirmed")
            # The original controller preserves scoped evidence on OFF.
            if status(runner).startswith("OFF |"):
                subprocess.run([runner, "off"], check=True, timeout=45)
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    a = sub.add_parser("install"); a.add_argument("runner")
    a = sub.add_parser("supervise"); a.add_argument("runner"); a.add_argument("parent", type=int)
    args = parser.parse_args()
    try:
        if args.mode == "install":
            home = Path.home()
            if os.environ.get("ZDOTDIR") and Path(os.environ["ZDOTDIR"]).resolve() != home.resolve():
                raise ValueError("nondefault ZDOTDIR requires review")
            backup = install(args.runner, home, Path(__file__).read_bytes(), str(Path(sys.executable).resolve()))
            print("Native ITR shell integration installed. Backup:", backup or "unchanged")
        else:
            supervise(checked_runner(args.runner), args.parent)
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as exc:
        print("HELD: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
