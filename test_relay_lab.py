import base64
import json
from pathlib import Path
import random
import socket
import subprocess
import sys
import tempfile
import unittest
import zlib
import itr_relay_lab as r

A, B = 'owner/alpha#1', 'owner/beta#2'


class RelayLabTests(unittest.TestCase):
    def test_conditional_reuses_only_bound_response(self):
        c=r.ConditionalRead(); calls=[]
        def fetch(a,d,k,e):
            calls.append(e); return (304,'v1',b'') if e else (200,'v1',b'value')
        for actor in (1,1,2): self.assertEqual(c.get(actor,A,'p',lambda *a:True,fetch),b'value')
        self.assertEqual(calls,[None,'v1',None])
    def test_authorization_denial_before_fetch(self):
        c=r.ConditionalRead(); c.get(1,A,'p',lambda *a:True,lambda *a:(200,'v',b'v'))
        with self.assertRaises(ValueError): c.get(1,A,'p',lambda *a:False,lambda *a:self.fail('fetch'))
        self.assertFalse(c.cache)
    def test_unbound_304(self):
        with self.assertRaises(ValueError): r.ConditionalRead().get(1,A,'p',lambda *a:True,lambda *a:(304,'v',b''))
    def test_cache_capacity(self):
        c=r.ConditionalRead(1)
        for k in ('p','q'): c.get(1,A,k,lambda *a:True,lambda *a:(200,'v',b'v'))
        self.assertEqual(len(c.cache),1); self.assertNotIn((1,A,'p'),c.cache)
    def test_codec_roundtrip(self):
        modes=['raw','zlib1','zlib3','zlib6','zlib9','sample']+(['zstd1','zstd3','zstd6'] if r.zstd else [])
        for d in (b'a',b'x'*24000,random.Random(12).randbytes(24000),b'\x00\xff'*12000):
            for mode in modes: self.assertEqual(r.unpack_part(r.pack_part(d,mode),len(d),r.sha(d)),d)
    def test_codec_digest_and_bounds(self):
        d=b'x'*24000; body=r.pack_part(d,'zlib6')
        for n,h in ((1,r.sha(d)),(len(d),'0'*64)):
            with self.assertRaises(ValueError): r.unpack_part(body,n,h)
    def test_codec_trailing_rejected(self):
        d=b'x'*1000; q=json.loads(r.pack_part(d,'zlib6').split(b'\n',1)[1]); q['base64']=base64.b64encode(base64.b64decode(q['base64'])+b'x').decode()
        with self.assertRaises(ValueError): r.unpack_part(b'ITR/2 PART\n'+r.canonical(q),len(d),r.sha(d))
    def test_sample_negative_witness(self):
        random_bytes=random.Random(42).randbytes(1024); d=bytearray(b'x'*24000)
        for i in (0,(len(d)-1024)//2,len(d)-1024): d[i:i+1024]=random_bytes
        d=bytes(d); self.assertGreater(len(r.pack_part(d,'sample')),len(r.pack_part(d,'zlib6')))
    def test_schedule_conservation(self):
        work={A:[10,40,90],B:[5,30,100]}; got=list(r.schedule(work,20))
        for k in work: self.assertEqual([c for route,c in got if route==k],work[k])
    def test_schedule_small_job_service(self):
        got=list(r.schedule({A:[100]*100,B:[1]},100)); self.assertEqual(got[:2],[(A,100),(B,1)])
    def test_schedule_invalid_cost(self):
        with self.assertRaises(ValueError): list(r.schedule({A:[0]},1))
    def test_queue_recovery_and_ack(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'db'; q=r.LabQueue(p); k=q.add(A,b'hello'); self.assertEqual(q.add(A,b'hello'),k); self.assertEqual(q.start(k),(A,r.sha(b'hello'),b'hello')); q.close()
            q=r.LabQueue(p); self.assertEqual(q.recover(),1); self.assertEqual(q.state(k),'HELD')
            with self.assertRaises(ValueError): q.start(k)
            with self.assertRaises(ValueError): q.ack(k,B,b'hello')
            q.ack(k,A,b'hello'); q.ack(k,A,b'hello'); self.assertEqual(q.state(k),'VERIFIED'); q.close()
    def test_queue_backpressure_and_route_identity(self):
        with tempfile.TemporaryDirectory() as d:
            q=r.LabQueue(Path(d)/'db',capacity=4,items=2)
            a=q.add(A,b'hi'); b=q.add(B,b'hi'); self.assertNotEqual(a,b)
            with self.assertRaises(ValueError): q.add(A,b'x')
            self.assertEqual(q.state(a),'QUEUED'); q.close()
    def test_queue_corrupted_data_not_claimed(self):
        with tempfile.TemporaryDirectory() as d:
            q=r.LabQueue(Path(d)/'db'); k=q.add(A,b'hi'); q.db.execute('UPDATE jobs SET data=?',(b'no',))
            with self.assertRaises(ValueError): q.start(k)
            self.assertEqual(q.state(k),'QUEUED'); q.close()
    def test_queue_abrupt_exit_transaction_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'db'; q=r.LabQueue(p); k=q.add(A,b'hi'); q.close()
            code='import sqlite3,os,sys;c=sqlite3.connect(sys.argv[1]);c.execute("BEGIN IMMEDIATE");c.execute("UPDATE jobs SET state=\'SENDING\'");os._exit(19)'
            self.assertEqual(subprocess.run([sys.executable,'-c',code,str(p)],timeout=5).returncode,19)
            q=r.LabQueue(p); self.assertEqual(q.state(k),'QUEUED'); q.close()
    def test_queue_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'db'; q=r.LabQueue(p); q.close(); s=Path(d)/'link'; s.symlink_to(p)
            with self.assertRaises(ValueError): r.LabQueue(s)
    def test_delta_exact(self):
        base=b'old'; final=base+b'new'; delta=r.append_delta(A,base,final)
        self.assertEqual(r.apply_delta(A,base,delta,r.sha(base),r.sha(final)),final)
    def test_delta_rewrite_and_wrong_base(self):
        with self.assertRaises(ValueError): r.append_delta(A,b'old',b'new')
        delta=r.append_delta(A,b'old',b'oldnew')
        with self.assertRaises(ValueError): r.apply_delta(A,b'bad',delta,r.sha(b'old'),r.sha(b'oldnew'))
    def test_delta_scope_and_tail(self):
        base=b'a'; final=b'ab'; delta=r.append_delta(A,base,final)
        with self.assertRaises(ValueError): r.apply_delta(B,base,delta,r.sha(base),r.sha(final))
        q=json.loads(delta); q['tail']='Yw=='
        with self.assertRaises(ValueError): r.apply_delta(A,base,r.canonical(q),r.sha(base),r.sha(final))
    def test_frame_multiple(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(r.frame(A,b'first')+r.frame(B,b'second'))
            self.assertEqual(r.read_frame(b,{A,B}),(A,b'first')); self.assertEqual(r.read_frame(b,{A,B}),(B,b'second'))
    def test_frame_rejections(self):
        for wire,allow in ((r.frame(A,b'hello')[:-1],{A}),(r.frame(A,b'hello'),{B}),(r.frame(A,b'hello')[:-1]+b'x',{A}),(r.HEADER.pack(b'ITRL',1,r.MAX+1,b'0'*32),{A})):
            a,b=socket.socketpair()
            with a,b:
                a.sendall(wire); a.shutdown(socket.SHUT_WR)
                with self.assertRaises(ValueError): r.read_frame(b,allow)
    def test_frame_timeout(self):
        a,b=socket.socketpair()
        with a,b:
            with self.assertRaises((TimeoutError,ValueError)): r.read_frame(b,{A},.02)
            self.assertIsNone(b.gettimeout())
