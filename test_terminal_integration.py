"""Terminal adapter integration controls. No network."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import itr_outbox as out
import itr_session as session
import itr_live as live


class TerminalIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.queue=out.rootdir(self.root/'queue')
        self.cfg=dict(routes={'alpha':'owner/alpha#1','beta':'owner/beta#2'},gh='/gh',itr='/itr')
        out.save(self.queue/'config.json',self.cfg)
        self.projects={}
        for route in self.cfg['routes']:
            p=self.root/route
            subprocess.run(['git','init','-q',str(p)],check=True)
            subprocess.run(['git','-C',str(p),'remote','add','origin','https://github.com/owner/'+route+'.git'],check=True)
            self.projects[route]=p
    def run_cli(self, route, *args, input=None):
        return subprocess.run([sys.executable,'-B',str(Path(session.__file__).parent/'itr.py'),'terminal','--root',str(self.queue),*args],cwd=self.projects[route],input=input,capture_output=True,timeout=15)
    def states(self):
        return [(p.parent,out.read(p)) for p in (self.queue/'sessions').glob('*/state.json')]
    def jobs(self):
        return [out.read(p) for p in self.queue.glob('*.json') if len(p.stem)==64]
    def test_batch_native_state_and_receipt(self):
        script=self.root/'script';script.write_text('v=retained\nexport v\nprintf "%s" "$v"\ncat <<\'END\'\n$literal\nEND\n')
        result=self.run_cli('alpha','--script',str(script))
        self.assertEqual(result.returncode,0,result.stderr)
        job,=self.jobs();h,body=base64.b64decode(job['data']).split(b'\n',1)
        self.assertEqual(json.loads(h)['project'],'alpha');self.assertEqual(body,b'retained$literal\n')
        self.assertEqual(job['dest'],'owner/alpha#1')
    def test_mismatched_route_never_runs(self):
        r=self.run_cli('alpha','--project','beta','--','/bin/sh','-c','printf should-not-run')
        self.assertNotEqual(r.returncode,0);self.assertEqual(self.states(),[])
    def test_child_stdin_not_terminal_input(self):
        r=self.run_cli('alpha','--','/bin/sh','-c','read x || printf EOF',input=b'not-a-command\n')
        self.assertEqual(r.returncode,0,r.stderr)
        job,=self.jobs();self.assertTrue(base64.b64decode(job['data']).endswith(b'\nEOF'))
    def test_timeout_retained_not_queued(self):
        r=self.run_cli('alpha','--timeout','.1','--','/bin/sh','-c','printf prefix; sleep 5')
        self.assertEqual(r.returncode,124,r.stderr)
        folder,state=self.states()[0];self.assertEqual(state['reason'],'CAPTURE_TIMEOUT')
        self.assertEqual(state['status'],'HELD');self.assertEqual(self.jobs(),[])
        c=dict(id=42,body='ITR/REQUEST 2\nsnapshot '+folder.name)
        self.assertEqual(live.response(self.queue,self.cfg,'owner/alpha#1',c)['status'],'BLOCKED')
    def test_route_change_blocks_staging(self):
        folder=out.rootdir(out.rootdir(self.queue/'sessions')/('a'*32))
        out.save(folder/'state.json',dict(schema=1,session=folder.name,route='alpha',status='COMPLETED',exit=0,adapter='terminal-v1',destination='owner/other#1'))
        self.assertEqual(session.stage(self.queue,self.cfg,folder),'HELD')
        self.assertEqual(self.jobs(),[])
    def test_two_projects_separate(self):
        for route in self.projects:
            r=self.run_cli(route,'--','/bin/sh','-c','printf '+route)
            self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(len(self.jobs()),2)
        for job in self.jobs():
            h,body=base64.b64decode(job['data']).split(b'\n',1);meta=json.loads(h)
            self.assertEqual(body,meta['project'].encode())
            self.assertEqual(job['dest'],self.cfg['routes'][meta['project']])
