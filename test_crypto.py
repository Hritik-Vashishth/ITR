import os
import pathlib
import tempfile
import unittest
from itr import envelope
from itr_crypto import authenticated_envelope, authenticated_unpack, keygen, load_key, tag

class CryptoTests(unittest.TestCase):
    key = bytes(range(32))
    def test_roundtrip(self):
        for data in (b"", b"hello", bytes(range(256))):
            self.assertEqual(authenticated_unpack(authenticated_envelope(data,self.key),self.key),data)
    def test_wrong_key(self):
        with self.assertRaises(ValueError):
            authenticated_unpack(authenticated_envelope(b"hello",self.key),b"x"*32)
    def test_recomputed_plain_hash(self):
        original = authenticated_envelope(b"hello",self.key)
        forged = envelope(b"world").replace("ITR/1","ITR/2",1)+"\n"+original.splitlines()[-1]
        with self.assertRaises(ValueError):
            authenticated_unpack(forged,self.key)
    def test_downgrade(self):
        with self.assertRaises(ValueError):
            authenticated_unpack(envelope(b"hello"),self.key)
    def test_tag_mutation(self):
        original = authenticated_envelope(b"hello",self.key)
        with self.assertRaises(ValueError):
            authenticated_unpack(original[:-1]+("0" if original[-1]!="0" else "1"),self.key)
    @unittest.skipUnless(os.name=="posix","POSIX key protection")
    def test_key_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/"key"
            keygen(p)
            self.assertEqual(len(load_key(p)),32)
            with self.assertRaises(FileExistsError): keygen(p)
            p.chmod(0o644)
            with self.assertRaises(ValueError): load_key(p)
            p.chmod(0o600)
            q=p.with_name("link"); q.symlink_to(p)
            with self.assertRaises(OSError): load_key(q)
    def test_short_key(self):
        with self.assertRaises(ValueError): tag(b"short",b"test")
