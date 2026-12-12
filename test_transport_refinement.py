"""Independent codec tests; all records are synthetic and remain offline."""
import base64
import hashlib
import io
import json
import random
import unittest
from unittest.mock import patch
import zlib

import itr_transport as t

R, I = 'fixture/private', 1


def legacy_part(data, index, previous, transfer):
    # Frozen RC2 encoder, independent of the new implementation.
    fields = {'index':index, 'previous':previous, 'sha256':hashlib.sha256(data).hexdigest(), 'base64':base64.b64encode(data).decode('ascii')}
    if transfer is not None:
        fields['transfer'] = transfer
    compressed = zlib.compress(data, 6)
    if len(compressed) < len(data):
        fields.update(codec='zlib', base64=base64.b64encode(compressed).decode('ascii'))
    fields['text_preview'] = data.decode('utf-8', errors='replace')
    encode = lambda f: 'ITR/2 PART\n' + json.dumps(f, sort_keys=True, separators=(',', ':'))
    body = encode(fields)
    if len(body) > 60000:
        del fields['text_preview']
        body = encode(fields)
    return body


class Codec(unittest.TestCase):
    def make(self, raw, policy='compact-v1'):
        records = {}
        def emit(body, index):
            records[index+1] = body
            return index+1
        cid, digest = t.send(R, I, io.BytesIO(raw), emit, t.identity(R,I,t.sha(raw)), policy)
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        return records, cid

    def receive(self, records, cid, output, **kw):
        t.retrieve(R,I,cid,output,lambda r,i,n:records[n],lambda body:b'legacy-v1',**kw)

    def reject(self, records, cid):
        output = io.BytesIO()
        with self.assertRaises((ValueError, KeyError, TypeError)):
            self.receive(records,cid,output)
        self.assertEqual(output.getvalue(),b'')

    def change(self, records, cid, kind, **kw):
        v=t.decode(records[cid],kind);v.update(kw);records[cid]=t.encode(kind,v)

    def test_corpus(self):
        rng=random.Random(42)
        for name, raw in [('text',b'ITR evidence\n'*65536),('unicode',('café 日本語 हिन्दी\n'*16000).encode()),('structured',b''.join(json.dumps({'row':i,'state':'qualified'}).encode()+b'\n' for i in range(16000))),('random',rng.randbytes(1048576)),('compressed',zlib.compress(rng.randbytes(262144))),('binary',bytes(range(256))*4096)]+[(str(n),b'x'*n) for n in (1,23999,24000,24001,47999,48000,48001)]:
            with self.subTest(name=name):
                old,c0=self.make(raw,'legacy-preview-v1');new,c1=self.make(raw)
                for records,cid in ((old,c0),(new,c1)):
                    out=io.BytesIO();self.receive(records,cid,out);self.assertEqual(out.getvalue(),raw)
                for i in range(1,c0):
                    q=t.decode(old[i],'PART');self.assertEqual(old[i],legacy_part(raw[(i-1)*t.CHUNK:i*t.CHUNK],i,q['previous'],q['transfer']))
                self.assertTrue(all('text_preview' not in t.decode(new[i],'PART') for i in range(1,c1)))
                oldsize=sum(len(x.encode()) for x in old.values());newsize=sum(len(x.encode()) for x in new.values())
                self.assertLessEqual(newsize,oldsize)
                if name in ('text','unicode','structured'):self.assertLess(newsize,len(raw))
                print('REFINEMENT_METRIC '+json.dumps(dict(corpus=name,source=len(raw),legacy=oldsize,compact=newsize,parts=c1-1)),flush=True)

    def test_random_uses_raw(self):
        a,c=self.make(random.Random(7).randbytes(t.CHUNK));self.assertEqual(t.decode(a[1],'PART').get('codec','raw'),'raw')

    def test_tiny_uses_raw(self):
        a,c=self.make(b'x');self.assertNotIn('codec',t.decode(a[1],'PART'))

    def test_v1_compatibility_dispatch(self):
        out=io.BytesIO();self.receive({1:'ITR/1\nfixture'},1,out);self.assertEqual(out.getvalue(),b'legacy-v1')

    def test_v1_auth_reject(self):
        out=io.BytesIO()
        with self.assertRaises(ValueError):self.receive({1:'ITR/1\nfixture'},1,out,receipt_check=lambda x:None)
        self.assertEqual(out.getvalue(),b'')

    def test_duplicate_keys(self):
        a,c=self.make(b'a');a[c]=a[c].replace('"bytes":1','"bytes":1,"bytes":1');self.reject(a,c)

    def test_nonfinite(self):
        a,c=self.make(b'a');a[c]=a[c].replace('"bytes":1','"bytes":NaN');self.reject(a,c)

    def test_limit_before_part_read(self):
        a,c=self.make(b'a');self.change(a,c,'RECEIPT',parts=t.MAX_PARTS+1,bytes=t.MAX_BYTES+1)
        seen=[];out=io.BytesIO()
        with self.assertRaises(ValueError):t.retrieve(R,I,c,out,lambda r,i,n:(seen.append(n),a[n])[1],lambda s:b'')
        self.assertEqual(seen,[c]);self.assertEqual(out.getvalue(),b'')

    def test_send_limit_before_post(self):
        calls=[]
        with patch.object(t,'MAX_BYTES',100):
            with self.assertRaises(ValueError):t.send(R,I,io.BytesIO(b'a'*101),lambda *x:calls.append(x))
        self.assertEqual(calls,[])

    def test_empty_before_post(self):
        calls=[]
        with self.assertRaises(ValueError):t.send(R,I,io.BytesIO(),lambda *x:calls.append(x))
        self.assertEqual(calls,[])

    def test_wrong_transfer_before_post(self):
        calls=[]
        with self.assertRaises(ValueError):t.send(R,I,io.BytesIO(b'a'),lambda *x:calls.append(x),'0'*64)
        self.assertEqual(calls,[])

    def test_screen_before_post(self):
        calls=[]
        with self.assertRaises(ValueError):t.send(R,I,io.BytesIO(b'fixture'),lambda *x:calls.append(x),screen=lambda s:['fixture'])
        self.assertEqual(calls,[])

    def test_oversize_record(self):
        a,c=self.make(b'a');a[c]+=' '*t.MAX_RECORD;self.reject(a,c)

    def test_oversize_base64(self):
        a,c=self.make(b'a');self.change(a,1,'PART',base64='A'*32004);self.reject(a,c)

    def test_invalid_base64(self):
        a,c=self.make(b'a');self.change(a,1,'PART',base64='!!');self.reject(a,c)

    def test_expansion(self):
        a,c=self.make(b'a');self.change(a,1,'PART',codec='zlib',base64=base64.b64encode(zlib.compress(b'a'*48000)).decode());self.reject(a,c)

    def test_zlib_truncated_and_trailing(self):
        for mutate in (lambda b:b[:-2],lambda b:b+b'x',lambda b:b+b):
            a,c=self.make(b'a'*24000);q=t.decode(a[1],'PART');self.change(a,1,'PART',base64=base64.b64encode(mutate(base64.b64decode(q['base64']))).decode());self.reject(a,c)

    def test_chain_cycle(self):
        a,c=self.make(b'a'*48001);self.change(a,3,'PART',previous=3);self.reject(a,c)

    def test_chain_bool(self):
        a,c=self.make(b'a'*48001);self.change(a,3,'PART',previous=True);self.reject(a,c)

    def test_missing_part(self):
        a,c=self.make(b'a'*48001);del a[1];self.reject(a,c)

    def test_bad_part_digest(self):
        a,c=self.make(b'a'*48001);self.change(a,1,'PART',sha256='0'*64);self.reject(a,c)

    def test_bad_final_digest(self):
        a,c=self.make(b'a'*48001);digest='0'*64;transfer=t.identity(R,I,digest)
        self.change(a,c,'RECEIPT',sha256=digest,transfer=transfer)
        for i in range(1,c):self.change(a,i,'PART',transfer=transfer)
        self.reject(a,c)

    def test_auth_hook_rejects_before_part_read(self):
        a,c=self.make(b'a');seen=[];out=io.BytesIO()
        def deny(r):raise ValueError('wrong key')
        with self.assertRaises(ValueError):t.retrieve(R,I,c,out,lambda r,i,n:(seen.append(n),a[n])[1],lambda s:b'',receipt_check=deny)
        self.assertEqual(seen,[c]);self.assertEqual(out.getvalue(),b'')


if __name__=='__main__':unittest.main(verbosity=2)
