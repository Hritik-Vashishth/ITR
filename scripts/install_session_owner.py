#!/usr/bin/env python3
"""Build and bind the terminal-lifetime owner relay without modifying prior releases."""
import hashlib
import os
from pathlib import Path
import stat
import sys

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
from build_owner_relay import build
import owner_native_session as native

BINDING = {"REPO": "Hritik-Vashishth/ITR-BRIDGE", "ISSUE": 1,
           "ACCOUNT": "Hritik-Vashishth", "ACCOUNT_ID": 82317308}


def main():
    home = Path.home()
    if os.environ.get("ZDOTDIR") and Path(os.environ["ZDOTDIR"]).resolve() != home.resolve():
        raise ValueError("nondefault ZDOTDIR requires review")
    root = home / ".itr"
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or root.is_symlink() or st.st_uid != os.getuid():
        raise ValueError("unsafe ITR root")
    directory = root / "owner-relay-3"
    if directory.exists() or directory.is_symlink():
        raise ValueError("owner-relay-3 already exists; no overwrite")
    build(root, BINDING)
    runner = directory / "run"
    pin = hashlib.sha256((directory / "relay.pyz").read_bytes()).hexdigest()
    native.PIN = pin
    native.checked_runner(runner)
    overlay = root / native.VERSION
    overlay.mkdir(mode=0o700, exist_ok=True)
    if overlay.is_symlink() or overlay.stat().st_uid != os.getuid() or overlay.stat().st_mode & 0o077:
        raise ValueError("unsafe overlay directory")
    console = overlay / "console.py"
    console_data = (SCRIPTS / "owner_console_session.py").read_bytes().replace(b"LOCAL_ARCHIVE_PIN", pin.encode())
    if console.is_symlink() or (console.exists() and console.read_bytes() != console_data):
        raise ValueError("existing console overlay differs")
    if not console.exists():
        native.atomic(console, console_data, 0o600)
    source = (SCRIPTS / "owner_native_session.py").read_bytes().replace(b"LOCAL_ARCHIVE_PIN", pin.encode())
    backup = native.install(runner, home, source, str(Path(sys.executable).resolve()))
    print("Terminal-lifetime ITR installed. Archive SHA-256:", pin)
    print("Startup backup:", backup or "unchanged")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        print("HELD:", exc, file=sys.stderr)
        raise SystemExit(1)
