"""Fortified live admission integration. No real GitHub access."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import itr_guard as g
import itr_live as live
import itr_outbox as out


class FortifiedIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.dest='owner/private#1'
        self.cfg=dict(routes={'a':self.dest},gh='/gh',itr='/itr')
        self.auth=dict(enabled=True,id=7,login='Owner',enabled_at=time.time()-100)
        out.save(self.root/'live.json',self.auth)
        self.c=dict(id=42,user=dict(id=7,login='owner'),issue_url='https://api.github.com/repos/owner/private/issues/1',body='ITR/REQUEST 2\nlist',created_at=live.stamp(time.time()-1),updated_at=live.stamp(time.time()-1))
    def enroll(self):
        with patch.object(out,'run',return_value=b'{"id":7,"login":"Owner"}'),patch.object(out,'check_private'):
            auth=live.fortify(self.root,self.cfg,self.auth,True)
        return auth,live.guarded_key(self.root,self.cfg,auth)
    def test_enrollment(self):
        auth,key=self.enroll();self.assertTrue(auth['fortified']);self.assertEqual(len(key),32)
        self.assertNotIn(key.hex(),(self.root/'guard-policy.json').read_text())
    def test_idempotent_enrollment(self):
        auth,key=self.enroll()
        with patch.object(out,'run',return_value=b'{"id":7,"login":"Owner"}'),patch.object(out,'check_private'):
            self.assertEqual(live.fortify(self.root,self.cfg,auth,True),auth)
        self.assertEqual(out.read(self.root/'live.json'),auth)
        self.assertEqual(g.key_at(self.root),key)
    def test_response_serialization_tamper(self):
        auth,key=self.enroll();live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
        p=next((self.root/'live-requests').glob('*.json'))
        with p.open('ab') as f:f.write(b' ')
        with self.assertRaisesRegex(ValueError,'serialization mismatch'):
            live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
    def test_no_consent(self):
        with self.assertRaises(ValueError):live.fortify(self.root,self.cfg,self.auth,False)
        self.assertFalse((self.root/'guard.key').exists())
    def test_wrong_account(self):
        with patch.object(out,'run',return_value=b'{"id":8,"login":"Other"}'):
            with self.assertRaises(ValueError):live.fortify(self.root,self.cfg,self.auth,True)
        self.assertFalse((self.root/'guard.key').exists())
    def test_route_expansion_holds_before_network(self):
        auth,key=self.enroll();cfg={**self.cfg,'routes':{'a':self.dest,'b':'owner/other#1'}}
        with patch.object(out,'run') as run:
            with self.assertRaises(ValueError):live.poll(self.root,cfg)
            run.assert_not_called()
    def test_missing_policy_no_downgrade(self):
        auth,key=self.enroll();(self.root/'guard-policy.json').unlink()
        with self.assertRaises(FileNotFoundError):live.guarded_key(self.root,self.cfg,auth)
    def test_missing_key_no_regenerate(self):
        auth,key=self.enroll();(self.root/'guard.key').unlink()
        with self.assertRaises(FileNotFoundError):live.guarded_key(self.root,self.cfg,auth)
    def test_repeated_response_same_bytes(self):
        auth,key=self.enroll()
        first=live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
        second=live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
        self.assertEqual(first,second)
        self.assertEqual(len(list((self.root/'live-requests').glob('*.claim'))),1)
    def test_same_id_changed_body_holds(self):
        auth,key=self.enroll();live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
        c=dict(self.c,body='ITR/REQUEST 2\nsnapshot '+'a'*32)
        with self.assertRaises(ValueError):live.handle(self.root,self.cfg,self.dest,c,guard_key=key)
    def test_response_tamper_holds(self):
        auth,key=self.enroll();live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
        p=next((self.root/'live-requests').glob('*.json'));v=out.read(p);v['status']='tampered';out.save(p,v)
        with self.assertRaises(ValueError):live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
    def test_claim_without_response_no_replay(self):
        auth,key=self.enroll();live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
        next((self.root/'live-requests').glob('*.json')).unlink()
        with patch.object(live,'response') as response:
            with self.assertRaises(ValueError):live.handle(self.root,self.cfg,self.dest,self.c,guard_key=key)
            response.assert_not_called()
    def test_legacy_mode_unchanged(self):
        self.assertIsNone(live.guarded_key(self.root,self.cfg,self.auth))
        self.assertEqual(live.handle(self.root,self.cfg,self.dest,self.c),live.handle(self.root,self.cfg,self.dest,self.c))
    def test_page_budget(self):
        with patch.object(out,'check_private',return_value=('owner/private','1')),patch.object(out,'run',return_value=json.dumps([[]]*17).encode()),patch.object(live,'handle') as handle:
            self.assertEqual(live.poll(self.root,self.cfg),{self.dest:'HELD:ValueError'})
            handle.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
