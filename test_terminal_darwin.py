"""Independent Darwin lifecycle controls with disposable synthetic children."""
from contextlib import closing
import errno
import io
import os
import select
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import itr_outbox as out
import itr_session as session
import itr_terminal as terminal


@unittest.skipUnless(sys.platform == 'darwin', 'Darwin lifecycle controls')
class DarwinLifecycleTests(unittest.TestCase):
    def capture(self, program, *, started=None, limit=128, timeout=3):
        log = io.BytesIO()
        code = terminal.capture_bytes([sys.executable, '-c', program], log, lambda _: None,
                                      started=started, limit=limit, timeout=timeout)
        return code, log.getvalue()

    def child(self, program):
        proc = subprocess.Popen([sys.executable, '-c', program], start_new_session=True,
                                stdout=subprocess.PIPE)
        self.addCleanup(proc.stdout.close)
        def cleanup():
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                proc.wait(timeout=3)
        self.addCleanup(cleanup)
        return proc

    def await_exit(self, proc):
        deadline = time.monotonic() + 3
        while not terminal.leader_exited(proc.pid):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.005)

    def deny(self, *_):
        raise PermissionError(errno.EPERM, 'injected policy denial')

    def test_completion_exit_and_reaping(self):
        pids = []
        for code in (0, 7):
            self.assertEqual(self.capture(f'print("marker"); raise SystemExit({code})',
                                          started=pids.append), (code, b'marker\n'))
        for pid in pids:
            with self.assertRaises(ChildProcessError):
                terminal.leader_exited(pid)

    def test_real_zombie_only_group(self):
        child = self.child('pass')
        self.await_exit(child)
        self.assertEqual(terminal.darwin_group_members(child.pid), {child.pid})
        with self.assertRaises(PermissionError):
            os.killpg(child.pid, signal.SIGKILL)
        terminal.terminate_group(child)
        self.assertEqual(child.returncode, 0)

    def test_permission_denial_for_live_leader(self):
        child = self.child('import time; time.sleep(10)')
        with patch.object(os, 'killpg', self.deny), self.assertRaises(PermissionError):
            terminal.terminate_group(child)
        self.assertEqual(child.returncode, -signal.SIGKILL)

    def descendant_group(self):
        child = self.child('import os,time; p=os.fork(); '
                           '(time.sleep(10),os._exit(0)) if p==0 else (print(p,flush=True),os._exit(0))')
        descendant = int(child.stdout.readline())
        self.await_exit(child)
        self.assertEqual(os.getpgid(descendant), child.pid)
        self.assertEqual(os.getsid(descendant), child.pid)
        return child, descendant

    def test_live_descendant_terminated_with_zombie_leader(self):
        child, descendant = self.descendant_group()
        with closing(select.kqueue()) as events:
            event = select.kevent(descendant, filter=select.KQ_FILTER_PROC,
                                  flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                  fflags=select.KQ_NOTE_EXIT)
            events.control([event], 0, 0)
            terminal.terminate_group(child)
            received, = events.control(None, 1, 2)
        self.assertEqual(received.ident, descendant)
        self.assertTrue(received.fflags & select.KQ_NOTE_EXIT)
        self.assertEqual(child.returncode, 0)

    def test_denied_live_descendant_is_not_zombie_reconciliation(self):
        child, descendant = self.descendant_group()
        kill_group = os.killpg
        wait_leader = child.wait

        def reap_fixture(*args, **kwargs):
            # Test-only rescue before reaping releases the owned group ID.
            self.assertIn(descendant, terminal.darwin_group_members(child.pid))
            kill_group(child.pid, signal.SIGKILL)
            return wait_leader(*args, **kwargs)

        with patch.object(os, 'killpg', self.deny), patch.object(child, 'wait', side_effect=reap_fixture) as wait:
            with self.assertRaises(PermissionError):
                terminal.terminate_group(child)
            wait.assert_called_once()

    def test_reaped_pid_is_never_signalled(self):
        child = self.child('pass')
        child.wait(timeout=3)
        with patch.object(os, 'killpg') as kill, self.assertRaises(ChildProcessError):
            terminal.terminate_group(child)
        kill.assert_not_called()

    def test_uncertain_group_inventory_is_held(self):
        with patch.object(terminal, 'darwin_group_members', side_effect=OSError('blocked')):
            with self.assertRaises(terminal.CaptureHeld) as held:
                self.capture('pass')
        self.assertEqual(held.exception.reason, 'CAPTURE_CLEANUP_UNRESOLVED')
        self.assertEqual(held.exception.cleanup_failure, 'OSError')

    def test_original_overflow_timeout_interrupt_and_handlers(self):
        before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        fixtures = [
            ('import os,time; os.write(1,b"overflow"); time.sleep(10)', {'limit': 2}, 'CAPTURE_TOO_LARGE', 125),
            ('import time; time.sleep(10)', {'timeout': .08}, 'CAPTURE_TIMEOUT', 124),
            ('import time; time.sleep(10)', {}, 'CAPTURE_INTERRUPTED', 143),
        ]
        for program, kwargs, reason, code in fixtures:
            pids = []
            def started(pid):
                pids.append(pid)
                if code == 143:
                    os.kill(os.getpid(), signal.SIGTERM)
            with patch.object(os, 'killpg', self.deny), self.assertRaises(terminal.CaptureHeld) as held:
                self.capture(program, started=started, **kwargs)
            self.assertEqual((held.exception.reason, held.exception.code), (reason, code))
            self.assertEqual(held.exception.cleanup_failure, 'PermissionError')
            self.assertEqual({sig: signal.getsignal(sig) for sig in before}, before)
            with self.assertRaises(ChildProcessError):
                terminal.leader_exited(pids[0])

    def test_unresolved_cleanup_never_stages_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = out.rootdir(Path(directory) / 'queue')
            cfg = {'routes': {'fixture': 'owner/fixture#1'}}
            with patch.object(terminal, 'darwin_group_members', side_effect=OSError('blocked')):
                code = session.capture(root, cfg, 'fixture', [sys.executable, '-c', 'pass'], bounded=True)
            self.assertEqual(code, 125)
            path, = (root / 'sessions').glob('*/state.json')
            value = out.read(path)
            self.assertEqual(value['status'], 'HELD')
            self.assertEqual(value['cleanup_failure'], 'OSError')
            self.assertEqual(list(root.glob('*.json')), [])

    def test_repeated_and_concurrent_process_groups_are_isolated(self):
        worker = ('import io,sys,itr_terminal as t;\n'
                  'for _ in range(6):\n'
                  ' b=io.BytesIO(); c=t.capture_bytes([sys.executable,"-c","print("+repr(sys.argv[1])+")"],'
                  'b,lambda _:None,limit=128,timeout=3); assert c==0 and b.getvalue().strip().decode()==sys.argv[1]\n')
        workers = [subprocess.Popen([sys.executable, '-B', '-c', worker, marker],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) for marker in ('left', 'right')]
        try:
            for proc in workers:
                _, stderr = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0, stderr)
        finally:
            for proc in workers:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
