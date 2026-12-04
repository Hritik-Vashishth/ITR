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
        gh.side_effect=[json.dumps({'private':True,'visibility':'private','full_name':'a/b'}),json.dumps({'id':42}),json.dumps({'id':42,'issue_url':'https://api.github.com/repos/a/b/issues/1','body':itr.envelope(b'test')}),json.dumps({'private':True,'visibility':'private','full_name':'a/b'})]
        itr.send('a/b', 1, b'test', allowed=['a/b#1'])
        self.assertEqual(gh.call_count, 4)
        args, kwargs = gh.call_args_list[1]
        self.assertEqual(args[-2:], ('--input', '-'))
        self.assertEqual(json.loads(kwargs['payload']), {'body': itr.envelope(b'test')})
        self.assertNotIn(itr.envelope(b'test'), args)
    @patch('itr.gh')
    def test_readback_mismatch(self,gh):
        gh.side_effect=[json.dumps({'private':True,'visibility':'private','full_name':'a/b'}),json.dumps({'id':42}),json.dumps({'body':itr.envelope(b'wrong')})]
        with self.assertRaises(ValueError): itr.send('a/b',1,b'test', allowed=['a/b#1'])
    @patch('itr.gh')
    def test_internal_and_destination_mismatch_rejected(self, gh):
        for visibility, name in [('internal', 'a/b'), ('private', 'a/other')]:
            gh.reset_mock()
            gh.return_value = json.dumps({
                'private': True, 'visibility': visibility, 'full_name': name,
            })
            with self.assertRaisesRegex(ValueError, 'private repository'):
                itr.send('a/b', 1, b'test', allowed=['a/b#1'])
            self.assertEqual(gh.call_count, 1)

    @patch('itr.gh')
    def test_invalid_inputs_do_not_contact_github(self, gh):
        for repo, issue, data in [('a/..', 1, b'x'), ('a/b', 0, b'x'),
                                  ('a/b', 1, b'x' * 40001), ('a/b', 1, b'\xff')]:
            with self.assertRaises(ValueError):
                itr.send(repo, issue, data, allowed=[f'{repo}#{issue}'])
        gh.assert_not_called()

    @patch('itr.gh')
    def test_post_timeout_is_ambiguous(self, gh):
        gh.side_effect = [
            json.dumps({'private': True, 'visibility': 'private', 'full_name': 'a/b'}),
            subprocess.TimeoutExpired('gh', 30),
        ]
        with self.assertRaisesRegex(ValueError, 'inspect the issue before retrying'):
            itr.send('a/b', 1, b'test', allowed=['a/b#1'])
        self.assertEqual(gh.call_count, 2)


class SecurityTests(unittest.TestCase):
    @patch('itr.gh')
    def test_secrets_never_reach_network(self, gh):
        cases = [b'password=synthetic-secret', b'-----BEGIN PRIVATE KEY-----',
                 b'ghp_' + b'x'*36, b'AKIA' + b'X'*16,
                 b'https://user:fakepass@example.invalid', b'Bearer '+b'x'*20,
                 'hidden\u202e text'.encode()]
        for data in cases:
            with self.assertRaisesRegex(ValueError, 'screening blocked') as cm:
                itr.send('a/b', 1, data, allowed=['a/b#1'])
            self.assertNotIn(data.decode(), str(cm.exception))
        gh.assert_not_called()

    @patch('itr.gh')
    def test_allowlist_denies_wrong_issue_and_missing_list(self, gh):
        for allowed in ([], ['a/b#2'], ['a/c#1']):
            with self.assertRaisesRegex(ValueError, 'allowlist'):
                itr.send('a/b', 1, b'clean report', allowed=allowed)
        gh.assert_not_called()

    @patch('itr.gh')
    def test_remote_identity_mismatch(self, gh):
        gh.side_effect = [
            json.dumps({'private':True,'visibility':'private','full_name':'a/b'}),
            json.dumps({'id':42}),
            json.dumps({'id':42,'issue_url':'https://api.github.com/repos/a/b/issues/2',
                        'body':itr.envelope(b'test')})]
        with self.assertRaisesRegex(ValueError, 'readback mismatch'):
            itr.send('a/b', 1, b'test', allowed=['a/b#1'])

    @patch('itr.gh')
    def test_visibility_change_detected(self, gh):
        gh.side_effect = [
            json.dumps({'private':True,'visibility':'private','full_name':'a/b'}),
            json.dumps({'id':42}),
            json.dumps({'id':42,'issue_url':'https://api.github.com/repos/a/b/issues/1',
                        'body':itr.envelope(b'test')}),
            json.dumps({'private':False,'visibility':'public','full_name':'a/b'})]
        with self.assertRaisesRegex(ValueError, 'private repository'):
            itr.send('a/b', 1, b'test', allowed=['a/b#1'])

if __name__ == '__main__':
    unittest.main()
