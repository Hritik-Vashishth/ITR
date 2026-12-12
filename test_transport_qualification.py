"""Offline transport qualification: no real credentials, no GitHub writes."""
import base64
import contextlib
import hashlib
import io
import json
import random
import time
import unittest
from unittest.mock import patch
import zlib

import itr_v2 as v
import itr_security as sec

REPO, ISSUE = 'fixture/private', 1

def sha(b):
    return hashlib.sha256(b).hexdigest()

class Transport(unittest.TestCase):
    def make(self, raw):
        records = {}
        transfer = sha(json.dumps([REPO, ISSUE, sha(raw)]).encode())
        def emit(body, index):
            cid = index + 1
            self.assertNotIn(cid, records)
            records[cid] = body
            return cid
        start = time.perf_counter_ns()
        with contextlib.redirect_stdout(io.StringIO()):
            cid = v.send_stream(REPO, ISSUE, io.BytesIO(raw), emit=emit, transfer=transfer)
        return records, cid, time.perf_counter_ns() - start

    def receive(self, records, cid, output, **kw):
        with patch('itr.destination'), patch.object(v, 'read', side_effect=lambda repo, issue, n: records[n]):
            v.retrieve(REPO, ISSUE, cid, output, **kw)

    def mutate(self, records, cid, kind, change):
        fields = v.decode(records[cid], kind)
        change(fields)
        records[cid] = v.encode(kind, fields)

    def reject(self, records, cid):
        output = io.BytesIO()
        with self.assertRaises((ValueError, KeyError, TypeError)):
            self.receive(records, cid, output)
        self.assertEqual(output.getvalue(), b'', 'Unverified bytes escaped staging')

    def test_corpus_and_measured_overhead(self):
        rng = random.Random(20261212)
        corpus = {
            'tiny': b'hello\n',
            'repetitive': b'ITR evidence\n'*65536,
            'structured': b''.join(json.dumps({'row':i,'state':'qualified','group':i%17}).encode()+b'\n' for i in range(16000)),
            'unicode': ('Unicode café हिन्दी 日本語 🧪\n'*16000).encode(),
            'binary': bytes(range(256))*4096,
            'random': rng.randbytes(1024*1024),
            'already_compressed': zlib.compress(rng.randbytes(256*1024)),
        }
        codecs = set()
        for n in (1,23999,24000,24001,47999,48000,48001):
            corpus['boundary_'+str(n)] = b'X'*n
        for label, raw in corpus.items():
            with self.subTest(corpus=label):
                records,cid,enc_ns = self.make(raw)
                out=io.BytesIO(); start=time.perf_counter_ns()
                self.receive(records,cid,out)
                dec_ns=time.perf_counter_ns()-start
                self.assertEqual(out.getvalue(),raw)
                receipt=v.decode(records[cid],'RECEIPT')
                self.assertEqual(receipt['sha256'],sha(raw))
                self.assertEqual(receipt['bytes'],len(raw))
                self.assertEqual(receipt['parts'],(len(raw)+23999)//24000)
                packed=encoded=0
                for i in range(1,cid):
                    p=v.decode(records[i],'PART')
                    codec=p.get('codec','raw');codecs.add(codec)
                    b=base64.b64decode(p['base64'],validate=True)
                    packed+=len(b);encoded+=len(p['base64'])
                    chunk=raw[(i-1)*24000:i*24000]
                    # Separate reconstruction path, only for trusted generated fixtures.
                    self.assertEqual(zlib.decompress(b) if codec=='zlib' else b,chunk)
                    self.assertEqual(p['sha256'],sha(chunk))
                    self.assertEqual(p['previous'],i-1 if i>1 else None)
                body_bytes=sum(len(b.encode()) for b in records.values())
                self.assertLessEqual(max(len(b) for b in records.values()),60000)
                print('ITR_METRIC '+json.dumps(dict(corpus=label,source_bytes=len(raw),packed_bytes=packed,base64_chars=encoded,comment_body_bytes=body_bytes,parts=receipt['parts'],encode_ms=enc_ns/1e6,decode_ms=dec_ns/1e6),sort_keys=True),flush=True)
        self.assertEqual(codecs,{'raw','zlib'})

    def test_empty(self):
        with self.assertRaises(ValueError):self.make(b'')

    def test_part_hash(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(sha256='0'*64));self.reject(r,c)

    def test_final_hash(self):
        r,c,_=self.make(b'a'*48001)
        # Keep transfer consistent with the deliberately wrong final hash.
        s='0'*64;t=sha(json.dumps([REPO,ISSUE,s]).encode())
        self.mutate(r,c,'RECEIPT',lambda p:p.update(sha256=s,transfer=t))
        for i in range(1,c):self.mutate(r,i,'PART',lambda p:p.update(transfer=t))
        self.reject(r,c)

    def test_transfer_mismatch(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(transfer='0'*64));self.reject(r,c)

    def test_missing_part(self):
        r,c,_=self.make(b'a'*48001);del r[1];self.reject(r,c)

    def test_wrong_order(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(index=2));self.reject(r,c)

    def test_loop(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,2,'PART',lambda p:p.update(previous=2));self.reject(r,c)

    def test_extra_predecessor(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(previous=999));self.reject(r,c)

    def test_invalid_base64(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(base64='not!base64'));self.reject(r,c)

    def test_unknown_codec(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(codec='unknown'));self.reject(r,c)

    def test_truncated_zlib(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(base64=base64.b64encode(base64.b64decode(p['base64'])[:-2]).decode()))
        self.reject(r,c)

    def test_trailing_bytes(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(base64=base64.b64encode(base64.b64decode(p['base64'])+b'extra').decode()))
        self.reject(r,c)

    def test_bounded_expansion(self):
        r,c,_=self.make(b'a'*48001)
        # Small benign expansion fixture; no high-resource decompression.
        self.mutate(r,1,'PART',lambda p:p.update(base64=base64.b64encode(zlib.compress(b'a'*48000)).decode()))
        self.reject(r,c)

    def test_receipt_length(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,c,'RECEIPT',lambda p:p.update(bytes=1));self.reject(r,c)

    def test_bool_index(self):
        r,c,_=self.make(b'a'*48001)
        self.mutate(r,1,'PART',lambda p:p.update(index=True));self.reject(r,c)

    def test_hmac_location_binding(self):
        r,c,_=self.make(b'a'*48001)
        receipt=v.decode(r[c],'RECEIPT'); key=b'local synthetic fixture key only'*2
        tag=sec.authenticate(REPO,ISSUE,c,receipt,key)
        self.assertTrue(sec.verify(REPO,ISSUE,c,receipt,key,tag))
        for repo,issue,cid,k in [('fixture/other',ISSUE,c,key),(REPO,2,c,key),(REPO,ISSUE,c+1,key),(REPO,ISSUE,c,b'wrong key'*4)]:
            with self.assertRaises(ValueError):sec.verify(repo,issue,cid,receipt,k,tag)
        out=io.BytesIO()
        with self.assertRaises(ValueError):self.receive(r,c,out,receipt_check=lambda x:sec.verify(REPO,ISSUE,c,x,key,'0'*64))
        self.assertEqual(out.getvalue(),b'')

    def test_secret_pattern_boundary(self):
        # Synthetic non-credential fixture. Never delivered to a remote endpoint.
        token=b'ghp_'+b'X'*36
        for n in (23998,23999,24000,24001):
            self.assertIn('github_token',sec.screen(io.BytesIO(b' '*n+token)))

if __name__=='__main__':unittest.main(verbosity=2)
