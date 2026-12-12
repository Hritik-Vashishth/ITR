import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import itr_outbox as o


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'receipt'
        self.data = b'{"status":"HELD"}\n'
        self.source.write_bytes(self.data)
        self.cfg = dict(routes={'research': 'example/private#1', 'alias': 'example/private#1'}, itr='/itr', gh='/gh')
        self.calls = []

    def queue(self, **kw):
        key = o.enqueue(self.root, self.cfg, 'research', self.source, **kw)
        return self.root / (key + '.json')

    def fake(self, argv, timeout=45):
        self.calls.append(argv)
        if argv[0] == '/gh':
            if '--paginate' in argv:
                return b'123\n'
            return b'{"private":true,"visibility":"private","full_name":"example/private"}'
        if argv[1] == 'relay':
            return b'Receipt: https://github.com/example/private/issues/1#issuecomment-123\n'
        if argv[1] == 'fetch':
            return self.data
        raise AssertionError(argv)

    def test_verified_and_no_repeat(self):
        p = self.queue()
        with patch.object(o, 'run', side_effect=self.fake):
            self.assertEqual(o.process(self.root, self.cfg, p), 'VERIFIED')
            self.assertEqual(o.process(self.root, self.cfg, p), 'VERIFIED')
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(o.read(p)['receipt'], 123)

    def test_snapshot_and_dedup(self):
        p = self.queue()
        self.assertEqual(o.enqueue(self.root, self.cfg, 'alias', self.source), p.stem)
        self.source.write_bytes(b'changed')
        with patch.object(o, 'run', side_effect=self.fake):
            self.assertEqual(o.process(self.root, self.cfg, p), 'VERIFIED')

    def test_unregistered(self):
        with self.assertRaisesRegex(ValueError, 'Unregistered'):
            o.enqueue(self.root, self.cfg, 'other', self.source)

    def test_symlink(self):
        target = self.root / 'link'
        target.symlink_to(self.source)
        with self.assertRaises(OSError):
            o.enqueue(self.root, self.cfg, 'research', target)

    def test_public_never_posts(self):
        p = self.queue()
        with patch.object(o, 'run', return_value=b'{"private":false}') as f:
            with self.assertRaisesRegex(ValueError, 'Private route'):
                o.process(self.root, self.cfg, p)
            self.assertEqual(f.call_count, 1)
        self.assertEqual(o.read(p)['status'], 'QUEUED')

    def test_tamper_never_posts(self):
        p = self.queue()
        v = o.read(p); v['sha256'] = '0'*64; o.save(p, v)
        with patch.object(o, 'run') as f:
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                o.process(self.root, self.cfg, p)
            f.assert_not_called()

    def test_route_change_never_posts(self):
        p = self.queue()
        self.cfg['routes']['research'] = 'example/other#1'
        with patch.object(o, 'run') as f:
            with self.assertRaisesRegex(ValueError, 'binding mismatch'):
                o.process(self.root, self.cfg, p)
            f.assert_not_called()

    def test_uncertain_no_post_and_readback(self):
        p = self.queue(uncertain=True)
        with patch.object(o, 'run', side_effect=self.fake):
            self.assertEqual(o.process(self.root, self.cfg, p), 'VERIFIED')
        self.assertFalse(any('relay' in a for a in self.calls))

    def test_crash_no_post(self):
        p = self.queue(); v = o.read(p); v['status'] = 'SENDING'; o.save(p, v)
        with patch.object(o, 'run', side_effect=self.fake):
            self.assertEqual(o.process(self.root, self.cfg, p), 'VERIFIED')
        self.assertFalse(any('relay' in a for a in self.calls))

    def test_ambiguous_delivery_never_resends(self):
        p = self.queue()
        def fail(argv, timeout=45):
            if 'relay' in argv: raise subprocess.TimeoutExpired(argv, timeout)
            if '--paginate' in argv: return b''
            return self.fake(argv, timeout)
        with patch.object(o, 'run', side_effect=fail) as f:
            self.assertEqual(o.process(self.root, self.cfg, p), 'UNCONFIRMED')
            self.assertEqual(o.process(self.root, self.cfg, p), 'UNCONFIRMED')
            self.assertEqual(o.process(self.root, self.cfg, p), 'UNCONFIRMED')
        self.assertEqual(sum('relay' in a.args[0] for a in f.call_args_list), 1)

    def test_duplicate_remote_hold(self):
        p = self.queue(uncertain=True)
        def dup(argv, timeout=45):
            if '--paginate' in argv: return b'123\n124\n'
            return self.fake(argv, timeout)
        with patch.object(o, 'run', side_effect=dup):
            self.assertEqual(o.process(self.root, self.cfg, p), 'UNCONFIRMED')
        self.assertFalse(any('relay' in a for a in self.calls))

    def test_readback_mismatch_hold(self):
        p = self.queue()
        def wrong(argv, timeout=45):
            if 'fetch' in argv: return b'wrong'
            return self.fake(argv, timeout)
        with patch.object(o, 'run', side_effect=wrong):
            self.assertEqual(o.process(self.root, self.cfg, p), 'UNCONFIRMED')

    def test_distinct_worker_submit_locks(self):
        with o.lock(self.root, 'worker.lock'), o.lock(self.root, 'submit.lock'):
            self.assertTrue(self.queue().exists())
        with o.lock(self.root, 'worker.lock'):
            with self.assertRaises(BlockingIOError):
                with o.lock(self.root, 'worker.lock'): pass


if __name__ == '__main__': unittest.main(verbosity=2)
