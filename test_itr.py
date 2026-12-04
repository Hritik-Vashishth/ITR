import json
import subprocess
import unittest
from unittest.mock import patch
import itr
class Tests(unittest.TestCase):
    def test_roundtrip(self):
        for b in (b'', b'hello\n', 'Unicode: café'.encode()):
            self.assertEqual(itr.unpack(itr.envelope(b)),b)
    def test_corruption(self):
        with self.assertRaises(ValueError): itr.unpack(itr.envelope(b'hello').replace('aGVsbG8=', 'd29ybGQ='))
    @patch('itr.gh')
    def test_public_rejected(self,gh):
        gh.return_value=json.dumps({'private':False,'full_name':'a/b'})
        with self.assertRaises(ValueError): itr.destination('a/b',1)
    @patch('itr.gh')
    def test_send_readback(self,gh):
        gh.side_effect=[json.dumps({'private':True,'visibility':'private','full_name':'a/b'}),json.dumps({'id':42}),json.dumps({'body':itr.envelope(b'test')})]
        itr.send('a/b', 1, b'test')
        self.assertEqual(gh.call_count, 3)
        args, kwargs = gh.call_args_list[1]
        self.assertEqual(args[-2:], ('--input', '-'))
        self.assertEqual(json.loads(kwargs['payload']), {'body': itr.envelope(b'test')})
        self.assertNotIn(itr.envelope(b'test'), args)
    @patch('itr.gh')
    def test_readback_mismatch(self,gh):
        gh.side_effect=[json.dumps({'private':True,'visibility':'private','full_name':'a/b'}),json.dumps({'id':42}),json.dumps({'body':itr.envelope(b'wrong')})]
        with self.assertRaises(ValueError): itr.send('a/b',1,b'test')
    @patch('itr.gh')
    def test_internal_and_destination_mismatch_rejected(self, gh):
        for visibility, name in [('internal', 'a/b'), ('private', 'a/other')]:
            gh.reset_mock()
            gh.return_value = json.dumps({
                'private': True, 'visibility': visibility, 'full_name': name,
            })
            with self.assertRaisesRegex(ValueError, 'private repository'):
                itr.send('a/b', 1, b'test')
            self.assertEqual(gh.call_count, 1)

    @patch('itr.gh')
    def test_invalid_inputs_do_not_contact_github(self, gh):
        for repo, issue, data in [('a/..', 1, b'x'), ('a/b', 0, b'x'),
                                  ('a/b', 1, b'x' * 40001), ('a/b', 1, b'\xff')]:
            with self.assertRaises(ValueError):
                itr.send(repo, issue, data)
        gh.assert_not_called()

    @patch('itr.gh')
    def test_post_timeout_is_ambiguous(self, gh):
        gh.side_effect = [
            json.dumps({'private': True, 'visibility': 'private', 'full_name': 'a/b'}),
            subprocess.TimeoutExpired('gh', 30),
        ]
        with self.assertRaisesRegex(ValueError, 'inspect the issue before retrying'):
            itr.send('a/b', 1, b'test')
        self.assertEqual(gh.call_count, 2)


if __name__ == '__main__':
    unittest.main()
