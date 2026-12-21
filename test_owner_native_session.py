import hashlib
import os
from pathlib import Path
import pty
import select
import shlex
import shutil
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from scripts import owner_native_session as ui


@unittest.skipUnless(shutil.which("zsh"), "zsh required")
class TerminalLifetimeNativeTests(unittest.TestCase):
    def test_native_shell_and_connected_indicator(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            runtime = home / "owner-relay-3"
            runtime.mkdir()
            archive = runtime / "relay.pyz"
            archive.write_bytes(b"offline fixture")
            state = runtime / "state"
            runner = runtime / "run"
            runner.write_text("#!" + sys.executable + "\n" + """
import os,sys,time,signal,subprocess
from pathlib import Path
s=Path(__file__).with_name('state')
a=sys.argv[1:]
if a==['version']: print('owner-relay-3')
elif a==['status']: print('CONNECTED | authenticated private bridge polling' if s.exists() else 'OFF | no ready owned listener')
elif a==['off']: s.unlink(missing_ok=True);print('OFF | fixture')
elif a[:2]==['on','--session'] and a[2]=='--owner-pid':
    assert sys.stdin.isatty()
    def stop(*_): s.unlink(missing_ok=True);raise SystemExit(0)
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP): signal.signal(sig,stop)
    s.touch()
    while s.exists(): time.sleep(.05)
elif a[:2]==['capture','--']: print('CAPTURE FIXTURE');subprocess.run(a[2:],check=True)
else: raise SystemExit(2)
""")
            runner.chmod(0o700)
            source = Path(ui.__file__).read_bytes().replace(ui.PIN.encode(), hashlib.sha256(archive.read_bytes()).hexdigest().encode())
            with patch.object(ui, "checked_runner", return_value=str(runner)):
                rc = home / ".zshrc"
                rc.write_text("PROMPT='NATIVE> '\n")
                backup = ui.install(runner, home, source, sys.executable)
                self.assertIsNotNone(backup)
                self.assertIsNone(ui.install(runner, home, source, sys.executable))
            pid, fd = pty.fork()
            if pid == 0:
                os.environ["HOME"] = str(home)
                os.environ["ZDOTDIR"] = str(home)
                os.environ["TERM"] = "xterm"
                os.execv(shutil.which("zsh"), ["zsh", "-i"])
            def read_until(token, timeout=12):
                acc = b""
                end = time.monotonic() + timeout
                while time.monotonic() < end:
                    if select.select([fd], [], [], .2)[0]:
                        try: acc += os.read(fd, 8192)
                        except OSError: break
                        if token in acc: return acc
                self.fail(f"missing {token!r}: {acc[-2000:]!r}")
            try:
                read_until(b"NATIVE> ")
                os.write(fd, b"itr on\n")
                out = read_until(b"{ITR:ON}")
                self.assertIn(b"CONNECTED |", out)
                os.write(fd, b"echo NORMAL_NATIVE_SHELL\n")
                out = read_until(b"NORMAL_NATIVE_SHELL\r\n")
                self.assertNotIn(b"CAPTURE FIXTURE", out)
                os.write(fd, b"itr run -- printf 'SCOPED_OUTPUT\\n'\n")
                out = read_until(b"CAPTURE FIXTURE")
                self.assertIn(b"CAPTURE FIXTURE", out)
                if b"SCOPED_OUTPUT\r\n" not in out:
                    out += read_until(b"SCOPED_OUTPUT\r\n")
                if b"{ITR:ON}" not in out.split(b"SCOPED_OUTPUT\r\n", 1)[-1]:
                    read_until(b"{ITR:ON}")
                os.write(fd, b"itr off\n")
                out = read_until(b"OFF | fixture")
                tail = out.split(b"OFF | fixture", 1)[-1]
                if b"NATIVE> " not in tail:
                    tail += read_until(b"NATIVE> ")
                self.assertNotIn(b"{ITR:ON}", tail)
                self.assertFalse(state.exists())
                os.write(fd, b"itr on\n")
                read_until(b"{ITR:ON}")
                self.assertTrue(state.exists())
                os.write(fd, b"exit\n")
                os.waitpid(pid, 0)
                pid = None
                self.assertFalse(state.exists())
            finally:
                os.close(fd)
                if pid is not None:
                    try: os.kill(pid, signal.SIGTERM)
                    except ProcessLookupError: pass
                    os.waitpid(pid, 0)

    def test_reject_displaced_or_symlink_startup(self):
        with tempfile.TemporaryDirectory() as d, patch.object(ui, "checked_runner", return_value="/fixture/run"):
            h = Path(d)
            (h / "original").write_text("x")
            (h / ".zshrc").symlink_to(h / "original")
            with self.assertRaises(ValueError):
                ui.install("fixture", h, b"source", sys.executable)


if __name__ == "__main__":
    unittest.main()
