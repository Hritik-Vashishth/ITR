import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import itr_terminal as t


class TerminalTests(unittest.TestCase):
    def run_capture(self, argv, limit=4096, timeout=3):
        log = io.BytesIO(); output = io.BytesIO()
        code = t.capture_bytes(argv, log, output.write, limit=limit, timeout=timeout)
        self.assertEqual(log.getvalue(), output.getvalue())
        return code, log.getvalue()

    def test_exact_binary(self):
        self.assertEqual(self.run_capture([sys.executable,'-c','import os;os.write(1,b"\\x00\\xff")']),(0,b'\0\xff'))
    def test_exit_status(self):
        self.assertEqual(self.run_capture(['/bin/sh','-c','exit 7']),(7,b''))
    def test_stdin_isolated(self):
        self.assertEqual(self.run_capture(['/bin/sh','-c','read x || printf EOF']),(0,b'EOF'))
    def test_combined_stream(self):
        self.assertEqual(self.run_capture(['/bin/sh','-c','printf one; printf two >&2']),(0,b'onetwo'))
    def test_exact_limit(self):
        self.assertEqual(self.run_capture(['/bin/sh','-c','printf 1234'],4),(0,b'1234'))
    def test_overflow_held(self):
        log=io.BytesIO()
        with self.assertRaises(t.CaptureHeld) as cm:
            t.capture_bytes(['/bin/sh','-c','printf 12345'],log,lambda b:None,limit=4)
        self.assertEqual(cm.exception.reason,'CAPTURE_TOO_LARGE');self.assertEqual(log.getvalue(),b'1234')
    def test_timeout(self):
        with self.assertRaises(t.CaptureHeld) as cm:self.run_capture(['/bin/sh','-c','sleep 5'],timeout=.1)
        self.assertEqual(cm.exception.code,124)
    def test_eof_without_exit_timeout(self):
        with self.assertRaises(t.CaptureHeld):self.run_capture(['/bin/sh','-c','exec >/dev/null 2>&1; sleep 5'],timeout=.1)
    def test_signal_cleanup(self):
        log=io.BytesIO(); before=signal.getsignal(signal.SIGTERM)
        with self.assertRaises(t.CaptureHeld) as cm:
            t.capture_bytes(['/bin/sh','-c','sleep 5'],log,lambda b:None,limit=100,started=lambda pid:os.kill(os.getpid(),signal.SIGTERM))
        self.assertEqual(cm.exception.code,143);self.assertEqual(signal.getsignal(signal.SIGTERM),before)
    def test_child_signal(self):
        self.assertEqual(self.run_capture(['/bin/sh','-c','kill -TERM $$'])[0],-15)
    def test_native_multiline_state(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a';p.write_text('v=hello\nexport v\nf() { printf "%s" "$v"; }\nf\ncd /\nprintf ":%s:" "$PWD"\ncat <<\'EOF\'\n$literal\nEOF\n')
            with t.script_command(p) as argv:
                p.write_text('printf changed');self.assertEqual(self.run_capture(argv),(0,b'hello:/:$literal\n'))
    def test_script_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'p';p.write_text('true');q=Path(d)/'q';q.symlink_to(p)
            with self.assertRaises(OSError):
                with t.script_command(q):pass
    def test_script_limit(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'p';p.write_bytes(b'x'*5)
            with patch.object(t,'SCRIPT_LIMIT',4),self.assertRaises(ValueError):
                with t.script_command(p):pass
    def test_bad_limit(self):
        with self.assertRaises(ValueError):self.run_capture(['/bin/sh','-c','true'],limit=0)
    def test_no_shell_interpolation(self):
        self.assertEqual(self.run_capture(['/usr/bin/printf','%s','$(echo bad); literal']),(0,b'$(echo bad); literal'))
