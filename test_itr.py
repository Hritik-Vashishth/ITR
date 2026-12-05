import io
import json
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import itr
import itr_v2

class Tests(unittest.TestCase):
    def test_roundtrip_v1(self):
        for b in (b'', b'hello\n', 'Unicode: café'.encode()):
            self.assertEqual(itr.unpack(itr.envelope(b)), b)

    def test_corruption_v1(self):
        with self.assertRaises(ValueError):
            itr.unpack(itr.envelope(b'hello').replace('aGVsbG8=', 'd29ybGQ='))

    @patch('itr.gh')
    def test_private_gate(self, gh):
        for visibility, name in [('public', 'a/b'), ('internal', 'a/b'), ('private', 'a/other')]:
            gh.return_value = json.dumps({'private': visibility != 'public', 'visibility': visibility, 'full_name': name})
            with self.assertRaises(ValueError):
                itr.send('a/b', 1, b'test')

    @patch('itr.gh')
    def test_invalid_and_empty(self, gh):
        for repo, issue, data in [('a/..', 1, b'x'), ('a/b', 0, b'x'), ('a/b', 1, b'')]:
            with self.assertRaises(ValueError):
                itr.send(repo, issue, data)
        gh.assert_not_called()

    @patch('itr.gh')
    def test_post_timeout(self, gh):
        gh.side_effect = [json.dumps({'private': True, 'visibility': 'private', 'full_name': 'a/b'}),
                          subprocess.TimeoutExpired('gh', 30)]
        with self.assertRaisesRegex(ValueError, 'inspect the issue before retrying'):
            itr.send('a/b', 1, b'test')

    def test_multipart(self):
        data = bytes(range(256)) * 1000
        bodies = {}
        def fake(*args, payload=None):
            if args[-1] == 'repos/a/b':
                return json.dumps({'private': True, 'visibility': 'private', 'full_name': 'a/b'})
            if '--method' in args:
                cid = len(bodies) + 1
                bodies[cid] = json.loads(payload)['body']
                self.assertLess(len(bodies[cid]), 65000)
                return json.dumps({'id': cid})
            cid = int(args[-1].split('/')[-1])
            return json.dumps({'body': bodies[cid], 'issue_url': 'https://api.github.com/repos/a/b/issues/1'})
        with patch('itr.gh', side_effect=fake):
            cid = itr.send('a/b', 1, data)
            result = io.BytesIO()
            itr_v2.retrieve('a/b', 1, cid, result)
            self.assertEqual(result.getvalue(), data)
            self.assertGreater(cid, 2)
            bodies[1] = bodies[1].replace('"index":1', '"index":2')
            result = io.BytesIO()
            with self.assertRaises(ValueError):
                itr_v2.retrieve('a/b', 1, cid, result)
            self.assertEqual(result.getvalue(), b'')

    @patch('itr.gh')
    def test_wrong_issue(self, gh):
        gh.return_value = json.dumps({'body': 'test', 'issue_url': 'https://api.github.com/repos/a/b/issues/2'})
        with self.assertRaises(ValueError):
            itr_v2.read('a/b', 1, 42)

    def test_ingest(self):
        with tempfile.TemporaryDirectory() as directory:
            data = bytes(range(256)) * 1000
            path = itr_v2.ingest(io.BytesIO(data), directory)
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(itr_v2.last_path(directory), path)
            with self.assertRaises(ValueError):
                itr_v2.ingest(io.BytesIO(b''), directory)
            self.assertEqual(itr_v2.last_path(directory), path)

    def test_capture_failure(self):
        import sys
        with tempfile.TemporaryDirectory() as directory:
            code = itr_v2.capture([sys.executable, '-c', 'import sys; print("test"); sys.exit(7)'], directory)
            self.assertEqual(code, 7)
            data = itr_v2.last_path(directory).read_bytes()
            self.assertIn(b'test', data)
            self.assertIn(b'ITR exit status: 7', data)

if __name__ == '__main__':
    unittest.main()
