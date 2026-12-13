import hashlib
import pathlib
import tempfile
import unittest
from itr_continuity import retain

class Tests(unittest.TestCase):
    def test_retention(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d); src = root/'original'; data = b'continuity\n'*3000
            src.write_bytes(data); digest = hashlib.sha256(data).hexdigest()
            p = retain(root, src, digest, 100000)
            self.assertEqual(retain(root, src, digest, 100000), p)
            src.unlink(); self.assertEqual(p.read_bytes(), data)
            self.assertEqual(p.stat().st_mode & 0o077, 0)
            self.assertEqual(len(list(p.parent.iterdir())), 1)
    def test_reject_digest_and_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d); src = root/'original'; src.write_bytes(b'abc')
            digest = hashlib.sha256(b'abc').hexdigest()
            for h, limit in [('0'*64,100),(digest,2),('../bad',100)]:
                with self.assertRaises(ValueError): retain(root, src, h, limit)
            self.assertEqual(list((root/'retained').iterdir()), [])
    def test_corrupt_existing(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d); src = root/'original'; src.write_bytes(b'abc')
            digest = hashlib.sha256(b'abc').hexdigest(); p = retain(root, src, digest, 100)
            p.write_bytes(b'wrong')
            with self.assertRaises(ValueError): retain(root, src, digest, 100)
            self.assertEqual(p.read_bytes(), b'wrong')
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d); src = root/'original'; src.write_bytes(b'abc')
            digest = hashlib.sha256(b'abc').hexdigest(); folder = root/'retained'; folder.mkdir(mode=0o700)
            (folder/(digest+'.payload')).symlink_to(src)
            with self.assertRaises(ValueError): retain(root, src, digest, 100)
            self.assertEqual(src.read_bytes(), b'abc')

if __name__ == '__main__': unittest.main(verbosity=2)
