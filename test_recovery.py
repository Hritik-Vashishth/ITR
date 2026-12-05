import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import itr_recovery as recovery
import itr_v2 as v2

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "report"
        self.source.write_bytes(b"x" * 25000)
        self.remote = {}
        self.fail = None
        for name, impl in [("post", self.post), ("read", self.read)]:
            p = patch.object(v2, name, impl)
            p.start()
            self.addCleanup(p.stop)
        p = patch("itr.destination", return_value="endpoint")
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(recovery, "reconcile", side_effect=self.reconcile)
        p.start()
        self.addCleanup(p.stop)

    def post(self, repo, issue, body):
        cid = len(self.remote) + 1
        if self.fail == "before":
            raise ValueError("timeout")
        self.remote[cid] = body
        if self.fail == "after":
            raise ValueError("timeout")
        return cid

    def read(self, repo, issue, cid):
        return self.remote[cid]

    def reconcile(self, repo, issue, body):
        ids = [i for i, b in self.remote.items() if b == body]
        if len(ids) != 1:
            raise ValueError("ambiguous")
        return ids[0]

    def deliver(self, resume=False):
        return recovery.deliver("a/b", 1, self.source, self.root / "journal", resume)

    def test_completed_idempotent(self):
        self.assertEqual(self.deliver(), self.deliver())
        self.assertEqual(len(self.remote), 3)

    def test_timeout_after_acceptance(self):
        self.fail = "after"
        with self.assertRaises(ValueError):
            self.deliver()
        self.fail = None
        with self.assertRaises(ValueError):
            self.deliver()
        self.assertEqual(self.deliver(True), 3)
        self.assertEqual(len(self.remote), 3)

    def test_timeout_before_acceptance_fails_closed(self):
        self.fail = "before"
        with self.assertRaises(ValueError):
            self.deliver()
        self.fail = None
        with self.assertRaises(ValueError):
            self.deliver(True)
        self.assertEqual(len(self.remote), 0)

    def test_corrupted_checkpoint(self):
        self.deliver()
        self.remote[1] = "corrupt"
        with self.assertRaises(ValueError):
            self.deliver()
        self.assertEqual(len(self.remote), 3)

    def test_duplicate_remote_match_fails_closed(self):
        self.fail = "after"
        with self.assertRaises(ValueError):
            self.deliver()
        self.fail = None
        self.remote[2] = self.remote[1]
        with self.assertRaises(ValueError):
            self.deliver(True)
        self.assertEqual(len(self.remote), 2)

    def test_interruption_after_checkpoint(self):
        original = self.post
        def interrupted(repo, issue, body):
            if len(self.remote) == 1:
                raise KeyboardInterrupt()
            return original(repo, issue, body)
        with patch.object(v2, "post", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.deliver()
        self.assertEqual(len(self.remote), 1)
        with self.assertRaises(ValueError):
            self.deliver(True)
        self.assertEqual(len(self.remote), 1)

    @unittest.skipUnless(__import__('os').name == 'posix', 'POSIX child lock fixture')
    def test_process_lock(self):
        import subprocess
        import sys
        import hashlib
        import json
        directory = v2.private_directory(self.root / "journal")
        identity = hashlib.sha256(json.dumps(["a/b", 1, v2.sha(self.source.read_bytes())]).encode()).hexdigest()
        lock = directory / (identity + ".lock")
        code = "import fcntl,sys; f=open(sys.argv[1],'a'); fcntl.flock(f,fcntl.LOCK_EX); print('READY',flush=True); sys.stdin.read()"
        child = subprocess.Popen([sys.executable, "-c", code, str(lock)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "READY")
            with self.assertRaises(BlockingIOError):
                self.deliver()
            self.assertFalse(self.remote)
        finally:
            child.communicate(timeout=5)
        self.assertEqual(self.deliver(), 3)

    def test_receipt_timeout_after_acceptance(self):
        original = self.post
        def interrupted(repo, issue, body):
            cid = original(repo, issue, body)
            if body.startswith("ITR/2 RECEIPT"):
                raise ValueError("receipt response lost")
            return cid
        with patch.object(v2, "post", side_effect=interrupted):
            with self.assertRaises(ValueError):
                self.deliver()
        self.assertEqual(self.deliver(True), 3)
        self.assertEqual(len(self.remote), 3)
