import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

import itr_live as live
import itr_outbox as out


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.now=int(time.time())
        self.cfg={'routes':{'alpha':'owner/alpha#1','alias':'owner/alpha#1','beta':'owner/beta#2'},'gh':'/gh','itr':'/itr'}
        self.auth=dict(enabled=True,id=10,login='owner',enabled_at=self.now-100)
        out.save(self.root/'live.json',self.auth)
        self.a=self.make('a','alpha',b'alpha live\n');self.b=self.make('b','beta',b'beta live\n')
    def make(self,key,route,data):
        p=out.rootdir(out.rootdir(self.root/'sessions')/(key*32))
        out.save(p/'state.json',dict(session=p.name,route=route,status='RUNNING',exit=None))
        (p/'capture.log').write_bytes(data);(p/'capture.log').chmod(0o600)
        return p
    def comment(self,body='list',**kw):
        c=dict(id=123,user=dict(id=10,login='Owner'),issue_url='https://api.github.com/repos/owner/alpha/issues/1',created_at=live.stamp(self.now-5),updated_at=live.stamp(self.now-5),body='ITR/REQUEST 2\n'+body)
        return dict(c,**kw)
    def valid(self,c):return live.valid(c,self.auth,'owner/alpha#1',self.now)
    def test_valid(self):self.assertTrue(self.valid(self.comment()))
    def test_bad_user(self):
        for u in ({'id':11,'login':'Owner'},{'id':10,'login':'other'},None):self.assertFalse(self.valid(self.comment(user=u)))
    def test_edited(self):self.assertFalse(self.valid(self.comment(updated_at=live.stamp(self.now))))
    def test_expired(self):self.assertFalse(self.valid(self.comment(created_at=live.stamp(self.now-601),updated_at=live.stamp(self.now-601))))
    def test_pre_enrollment(self):self.assertFalse(self.valid(self.comment(created_at=live.stamp(self.now-101),updated_at=live.stamp(self.now-101))))
    def test_grammar(self):
        for b in ('snapshot ../../etc/passwd','run ls','snapshot '+('a'*32)+'\nextra','snapshot latest'):self.assertFalse(self.valid(self.comment(b)))
    def test_wrong_issue(self):self.assertFalse(self.valid(self.comment(issue_url='https://api.github.com/repos/owner/beta/issues/2')))
    def test_list_isolated(self):
        v=live.response(self.root,self.cfg,'owner/alpha#1',self.comment());self.assertEqual([x['session'] for x in v['sessions']],[self.a.name])
    def test_running_snapshot(self):
        v=live.response(self.root,self.cfg,'owner/alpha#1',self.comment('snapshot '+self.a.name));self.assertEqual(v['tail'],'alpha live\n');self.assertEqual(v['capture_status'],'RUNNING');self.assertEqual(v['prefix_sha256'],out.digest(b'alpha live\n'))
    def test_cross_project_denied(self):
        v=live.response(self.root,self.cfg,'owner/alpha#1',self.comment('snapshot '+self.b.name));self.assertEqual(v['status'],'SESSION_UNAVAILABLE')
    def test_secret_before_tail_blocks(self):
        (self.a/'capture.log').write_bytes(b'ghp_'+b'X'*36+b'z'*25000)
        v=live.response(self.root,self.cfg,'owner/alpha#1',self.comment('snapshot '+self.a.name));self.assertEqual(v['status'],'BLOCKED');self.assertNotIn('tail',v)
    def test_symlink_blocked(self):
        (self.a/'capture.log').unlink();(self.a/'capture.log').symlink_to(self.b/'capture.log')
        self.assertEqual(live.response(self.root,self.cfg,'owner/alpha#1',self.comment('snapshot '+self.a.name))['status'],'CAPTURE_UNAVAILABLE')
    def test_repeated_request_immutable(self):
        c=self.comment('snapshot '+self.a.name);k=live.handle(self.root,self.cfg,'owner/alpha#1',c)
        (self.a/'capture.log').write_bytes(b'new data');self.assertEqual(live.handle(self.root,self.cfg,'owner/alpha#1',c),k)
        self.assertEqual(len(list(self.root.glob(k+'.json'))),1)
    def test_poll_unique_dest_and_cooldown(self):
        def run(args,timeout=60):
            return json.dumps([[self.comment()] if 'owner/alpha' in args[-1] else []]).encode()
        with patch.object(out,'check_private',side_effect=lambda cfg,d:d.split('#')),patch.object(out,'run',side_effect=run) as f:
            self.assertEqual(live.poll(self.root,self.cfg,self.now),{'owner/alpha#1':1,'owner/beta#2':0});self.assertEqual(live.poll(self.root,self.cfg,self.now+1),{});self.assertEqual(f.call_count,2)
    def test_disabled_no_network(self):
        out.save(self.root/'live.json',dict(self.auth,enabled=False))
        with patch.object(out,'run') as f:self.assertEqual(live.poll(self.root,self.cfg,self.now),{});f.assert_not_called()
    def test_failure_backoff(self):
        with patch.object(out,'check_private',side_effect=OSError) as f:
            self.assertEqual(live.poll(self.root,self.cfg,self.now),{'owner/alpha#1':'HELD:OSError','owner/beta#2':'HELD:OSError'});self.assertEqual(live.poll(self.root,self.cfg,self.now+61),{});self.assertEqual(f.call_count,2)

    def test_actual_running_process(self):
        import itr_session
        out.save(self.root/'config.json',self.cfg)
        env=dict(os.environ,PYTHONPATH=str(Path(itr_session.__file__).parent))
        argv=[sys.executable,'-B','-c','import itr_session as s,sys;sys.exit(s.main(sys.argv[1:]))','--root',str(self.root),'run','--project','alpha','--',sys.executable,'-c','import os,time;print("actual-live",flush=True);deadline=time.monotonic()+20\nwhile not os.path.exists('+repr(str(self.root/'release'))+') and time.monotonic()<deadline: time.sleep(.05)']
        child=subprocess.Popen(argv,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                found=[p for p,v in live.sessions(self.root,self.cfg,'owner/alpha#1') if p!=self.a and (p/'capture.log').exists() and b'actual-live' in (p/'capture.log').read_bytes()]
                if found:break
                time.sleep(.025)
            self.assertTrue(found)
            v=live.response(self.root,self.cfg,'owner/alpha#1',self.comment('snapshot '+found[0].name))
            self.assertEqual(v['tail'],'actual-live\n');self.assertEqual(v['capture_status'],'RUNNING');self.assertIsNone(child.poll())
        finally:
            (self.root/'release').touch()
            child.communicate(timeout=25)
        self.assertEqual(child.returncode,0)
    def test_paused_worker_no_network(self):
        import itr_session
        out.save(self.root/'config.json',self.cfg);out.save(self.root/'pause.json',{'paused':True})
        with patch.object(out,'run') as f:
            self.assertEqual(itr_session.main(['--root',str(self.root),'pump']),0);f.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
