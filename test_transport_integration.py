"""Integration controls for existing and new recovery journals, offline."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import itr_recovery as recovery
import itr_v2 as v2
import itr_transport as transport
import itr_outbox as outbox


class Integration(unittest.TestCase):
    def test_legacy_journal_reconciliation_and_new_policy(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            raw=b'legacy journal\n'*3000
            repo,issue='fixture/private',1
            identity=transport.identity(repo,issue,transport.sha(raw))
            source=root/'source';source.write_bytes(raw)
            directory=v2.private_directory(root/'journal')
            old=transport.part_body(raw[:transport.CHUNK],1,None,identity,'legacy-preview-v1')
            remote={1:old}
            recovery.save(directory/(identity+'.json'),{'identity':identity,'ids':[1],'pending':None,'remote_claim':False})
            def post(r,i,b):
                n=len(remote)+1;remote[n]=b;return n
            with patch('itr.destination'),patch.object(v2,'read',side_effect=lambda r,i,n:remote[n]),patch.object(v2,'post',side_effect=post):
                cid=recovery.deliver(repo,issue,source,directory)
                self.assertEqual(recovery.deliver(repo,issue,source,directory),cid)
                self.assertEqual(remote[1],old)
                state=json.loads((directory/(identity+'.json')).read_text())
                self.assertEqual(state['encoding_policy'],'legacy-preview-v1')
                self.assertEqual(len(remote),3)
                result=io.BytesIO();v2.retrieve(repo,issue,cid,result);self.assertEqual(result.getvalue(),raw)
                source.write_bytes(raw+b'new')
                cid2=recovery.deliver(repo,issue,source,directory)
                newidentity=transport.identity(repo,issue,transport.sha(source.read_bytes()))
                self.assertEqual(json.loads((directory/(newidentity+'.json')).read_text())['encoding_policy'],'compact-v1')
                self.assertNotIn('text_preview',v2.decode(remote[4],'PART'))
                self.assertEqual(len(remote),6)
                result=io.BytesIO();v2.retrieve(repo,issue,cid2,result);self.assertEqual(result.getvalue(),source.read_bytes())

    def test_direct_outbox_sensitive_fixture_held(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            p=root/'source';p.write_bytes(b'ghp_'+b'X'*36)
            with self.assertRaises(ValueError):outbox.enqueue(root,{'routes':{'fixture':'fixture/private#1'}},'fixture',p)
            self.assertFalse(list(root.glob('*.json')))

    def test_v1_real_envelope(self):
        import itr
        raw=b'\x00old ITR/1 \xff'
        with patch('itr.destination'),patch.object(v2,'read',return_value=itr.envelope(raw)):
            result=io.BytesIO();v2.retrieve('fixture/private',1,1,result)
        self.assertEqual(result.getvalue(),raw)


if __name__=='__main__':unittest.main(verbosity=2)
