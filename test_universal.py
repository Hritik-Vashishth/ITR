import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import itr_adapters as a
import itr_claim as c
import itr_recovery as r
import itr_security as s
import itr_v2 as v

class UniversalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.journal = self.root / "journal"

    def relay(self, data, **kw):
        return a.relay("stdin:", "file:" + str(self.root / "out"),
                       io.BytesIO(data), directory=self.journal, **kw)

    def test_stdin_binary_exact(self):
        data = bytes(range(256)) * 300
        self.relay(data)
        self.assertEqual((self.root / "out").read_bytes(), data)

    def test_no_overwrite(self):
        self.relay(b"first")
        with self.assertRaises(FileExistsError):
            self.relay(b"second")
        self.assertEqual((self.root / "out").read_bytes(), b"first")

    def test_digest_mismatch(self):
        with self.assertRaises(ValueError):
            self.relay(b"data", expected_sha256="0" * 64)
        self.assertFalse((self.root / "out").exists())

    def test_boundary_screening(self):
        data = b"x" * 23995 + b"ghp_" + b"a" * 36
        self.assertIn("github_token", s.screen(io.BytesIO(data)))
        with self.assertRaises(ValueError):
            self.relay(data)
        self.assertFalse((self.root / "out").exists())

    def test_unknown_scheme(self):
        with self.assertRaises(ValueError):
            a.resolve("exec:unsafe", a.SOURCES)

    def test_remote_requires_review(self):
        with self.assertRaises(ValueError):
            a.relay("stdin:", "github:a/b#1", io.BytesIO(b"data"), directory=self.journal)

    def test_remote_adapter_parameters(self):
        with patch.object(r, "deliver", return_value=5) as deliver:
            a.relay("stdin:", "github:a/b#1", io.BytesIO(b"data"),
                    directory=self.journal, reviewed=True, remote_claim=True)
        self.assertEqual(deliver.call_args.args[:2], ("a/b", 1))
        self.assertTrue(deliver.call_args.kwargs["screen"])
        self.assertTrue(deliver.call_args.kwargs["remote_claim"])
        self.assertEqual(deliver.call_args.kwargs["expected_sha256"], hashlib.sha256(b"data").hexdigest())

    def test_authentication_binding(self):
        receipt = {"sha256": "a" * 64, "parts": 1, "bytes": 3, "last": 8}
        key = b"k" * 32
        tag = s.authenticate("a/b", 1, 9, receipt, key)
        self.assertTrue(s.verify("A/B", 1, 9, receipt, key, tag))
        for repo, issue, cid, body, secret in [
            ("a/c", 1, 9, receipt, key), ("a/b", 2, 9, receipt, key),
            ("a/b", 1, 10, receipt, key), ("a/b", 1, 9, dict(receipt, bytes=4), key),
            ("a/b", 1, 9, receipt, b"z" * 32)]:
            with self.assertRaises(ValueError):
                s.verify(repo, issue, cid, body, secret, tag)

    @unittest.skipUnless(os.name == 'posix', 'POSIX-specific security or installer test')
    def test_key_permissions(self):
        p = self.root / "key"
        p.write_bytes(b"k" * 32)
        p.chmod(0o600)
        self.assertEqual(s.read_key(p), b"k" * 32)
        p.chmod(0o644)
        with self.assertRaises(ValueError):
            s.read_key(p)

    @unittest.skipUnless(os.name == 'posix', 'POSIX-specific security or installer test')
    def test_key_symlink(self):
        p = self.root / "key"
        p.write_bytes(b"k" * 32)
        p.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(p)
        with self.assertRaises(OSError):
            s.read_key(link)

    def test_streaming_over_old_limit(self):
        p = self.root / "large"
        with p.open("wb") as f:
            f.truncate(65 * 1024 * 1024)
        def inspect(repo, issue, snapshot, directory, identity, resume, remote_claim):
            total = 0
            while chunk := snapshot.read(v.CHUNK):
                total += len(chunk)
            self.assertEqual(total, 65 * 1024 * 1024)
            return 42
        with patch("itr.destination"), patch.object(r, "deliver_snapshot", side_effect=inspect):
            self.assertEqual(r.deliver("a/b", 1, p, self.journal), 42)

    def test_claim_contention(self):
        refs = {}
        def api(endpoint, payload=None):
            if endpoint.endswith("/actions/permissions"):
                return {"enabled": False}
            if payload is not None:
                ref = payload["ref"]
                if ref in refs:
                    raise ValueError("exists")
                refs[ref] = payload["sha"]
                return {}
            ref = "refs/" + endpoint.split("/ref/", 1)[1]
            return {"ref": ref, "object": {"sha": refs[ref]}}
        with patch.object(c, "api", side_effect=api):
            self.assertTrue(c.ensure("a/b", "a"*64, "b"*40))
            with self.assertRaises(ValueError):
                c.ensure("a/b", "a"*64, "c"*40)
            self.assertTrue(c.ensure("a/b", "a"*64, "b"*40, True))

    def test_claim_lost_response(self):
        ref = "refs/heads/itr-claims/" + "a"*64
        def api(endpoint, payload=None):
            if endpoint.endswith("/actions/permissions"):
                return {"enabled": False}
            if payload is not None:
                raise subprocess.TimeoutExpired("gh", 30)
            return {"ref": ref, "object": {"sha": "b"*40}}
        with patch.object(c, "api", side_effect=api):
            self.assertTrue(c.ensure("a/b", "a"*64, "b"*40))

    def test_cli_local(self):
        src = self.root / "in"
        src.write_bytes(b"hello")
        out = self.root / "out"
        result = subprocess.run([sys.executable, "itr.py", "relay",
            "--source", "file:" + str(src), "--destination", "file:" + str(out),
            "--directory", str(self.journal)], capture_output=True, check=True)
        self.assertEqual(out.read_bytes(), b"hello")
        self.assertIn(b"VERIFIED SHA256", result.stdout)

    def test_bearer_tab_screening(self):
        self.assertIn("bearer", s.screen(io.BytesIO(b"Authorization:\tBearer\t" + b"a"*20)))

    def test_claim_actions_gate(self):
        with patch.object(c, "api", return_value={"enabled": True}) as api:
            with self.assertRaises(ValueError):
                c.ensure("a/b", "a"*64, "b"*40)
            self.assertEqual(api.call_count, 1)

    def test_cli_authentication(self):
        import itr
        key = self.root / "key"
        key.write_bytes(b"k"*32)
        key.chmod(0o600)
        receipt = {"sha256": "a"*64, "parts": 1, "bytes": 3, "last": 8}
        base = ["--repo", "a/b", "--issue", "1", "--comment", "9", "--key-file", str(key)]
        tag = s.authenticate("a/b", 1, 9, receipt, b"k"*32)
        with patch.object(itr, "destination"), patch.object(v, "read", return_value=v.encode("RECEIPT", receipt)):
            with patch.object(sys, "argv", ["itr", "verify-auth", *base, "--tag", tag]):
                self.assertEqual(itr.main(), 0)
            with patch.object(sys, "argv", ["itr", "verify-auth", *base, "--tag", "0"*64]):
                self.assertEqual(itr.main(), 1)

    @unittest.skipUnless(os.name == 'posix', 'POSIX-specific security or installer test')
    def test_installer_idempotent(self):
        home = self.root / "home"
        home.mkdir()
        env = dict(os.environ, HOME=str(home))
        for _ in range(2):
            subprocess.run(["sh", "install.sh"], env=env, check=True, capture_output=True)
        launcher = home / ".local/bin/itr"
        subprocess.run([str(launcher), "--help"], env=env, check=True, capture_output=True)

    def test_authenticated_fetch_rejects_before_output(self):
        receipt = {"sha256": "a"*64, "parts": 1, "bytes": 3, "last": 8}
        out = io.BytesIO()
        def check(body):
            s.verify("a/b", 1, 9, body, b"k"*32, "0"*64)
        with patch("itr.destination"), patch.object(v, "read", return_value=v.encode("RECEIPT", receipt)) as read:
            with self.assertRaises(ValueError):
                v.retrieve("a/b", 1, 9, out, receipt_check=check)
            self.assertEqual(read.call_count, 1)
        self.assertEqual(out.getvalue(), b"")

    def test_private_directory_rejects_non_directory(self):
        p = self.root / "file"
        p.write_bytes(b"x")
        p.chmod(0o600)
        with self.assertRaises((ValueError, OSError)):
            v.private_directory(p)

    @unittest.skipUnless(os.name == 'posix', 'POSIX-specific security or installer test')
    def test_private_directory_rejects_symlink(self):
        p = self.root / "actual"
        p.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(p, target_is_directory=True)
        with self.assertRaises(ValueError):
            v.private_directory(link)

    @unittest.skipUnless(os.name == 'posix', 'POSIX-specific security or installer test')
    def test_private_directory_rejects_other_owner(self):
        from types import SimpleNamespace
        import stat
        p = self.root / "actual"
        p.mkdir(mode=0o700)
        with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=os.getuid()+1)):
            with self.assertRaises(ValueError):
                v.private_directory(p)

    def test_stdout_exact(self):
        out = io.BytesIO()
        data = bytes(range(256))*100
        a.relay("stdin:", "stdout:", io.BytesIO(data), directory=self.journal, stdout=out)
        self.assertEqual(out.getvalue(), data)

    def test_verified_github_source(self):
        data = b"verified payload"
        def retrieve(repo, issue, cid, out):
            self.assertEqual((repo, issue, cid), ("a/b", 1, 9))
            out.write(data)
        with patch.object(v, "retrieve", side_effect=retrieve), patch.object(v, "private_directory", return_value=self.root):
            a.relay("github:a/b#1@9", "file:" + str(self.root / "out"), io.BytesIO(), directory=self.journal)
        self.assertEqual((self.root / "out").read_bytes(), data)

    def test_github_source_rejects_failed_reconstruction(self):
        def retrieve(repo, issue, cid, out):
            out.write(b"partial")
            raise ValueError("corrupt")
        with patch.object(v, "retrieve", side_effect=retrieve), patch.object(v, "private_directory", return_value=self.root):
            with self.assertRaises(ValueError):
                a.relay("github:a/b#1@9", "file:" + str(self.root / "out"), io.BytesIO(), directory=self.journal)
        self.assertFalse((self.root / "out").exists())

    def test_last_source(self):
        v.ingest(io.BytesIO(b"capture"), self.journal)
        a.relay("last:" + str(self.journal), "file:" + str(self.root / "out"), io.BytesIO(), directory=self.journal)
        self.assertEqual((self.root / "out").read_bytes(), b"capture")

    def test_adapter_registration(self):
        name = "test-adapter"
        try:
            a.register_adapter(a.SOURCES, name, a.stdin_source)
            self.assertIs(a.resolve(name + ":", a.SOURCES)[0], a.stdin_source)
            with self.assertRaises(ValueError):
                a.register_adapter(a.SOURCES, name, a.file_source)
        finally:
            a.SOURCES.pop(name, None)

    def test_portable_archive(self):
        import build
        archive = build.build(self.root / "itr.pyz")
        with self.assertRaises(FileExistsError):
            build.build(archive)
        result = subprocess.run([sys.executable, str(archive), "relay", "--source", "stdin:",
            "--destination", "stdout:", "--directory", str(self.journal)], input=b"hello",
            capture_output=True, check=True)
        self.assertEqual(result.stdout, b"hello")
        self.assertIn(b"VERIFIED SHA256", result.stderr)

    def test_platform_lock(self):
        import itr_platform as platform
        path = self.root / "lock"
        with platform.exclusive_lock(path):
            with self.assertRaises(BlockingIOError):
                with platform.exclusive_lock(path):
                    self.fail("second lock acquired")
        with platform.exclusive_lock(path):
            pass
