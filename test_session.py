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


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cfg = {'schema': 1, 'itr': '/itr', 'gh': '/gh', 'routes': {
            'alpha': 'owner/alpha#1', 'beta': 'owner/beta#2', 'gamma': 'owner/gamma#3'}}
        out.save(self.root / 'config.json', self.cfg)
        self.work = self.root / 'work'; self.work.mkdir()
        self.projects = {}
        for name in self.cfg['routes']:
            p = self.work / name; p.mkdir()
            subprocess.run(['git', 'init', '-q', str(p)], check=True)
            subprocess.run(['git', '-C', str(p), 'remote', 'add', 'origin', 'git@github.com:owner/' + name + '.git'], check=True)
            self.projects[name] = p

    def jobs(self):
        return [out.read(p) for p in self.root.glob('*.json') if len(p.stem) == 64]

    def start(self, name, message, code=0):
        env = dict(os.environ, PYTHONPATH=str(Path(session.__file__).parent))
        return subprocess.Popen([sys.executable, '-B', '-c', 'import itr_session as s,sys;sys.exit(s.main(sys.argv[1:]))', '--root', str(self.root), 'run', '--', sys.executable, '-c', 'import time,sys;print('+repr(message)+',flush=True);time.sleep(.1);sys.exit('+str(code)+')'], cwd=self.projects[name], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_remote_formats(self):
        for remote in ['https://github.com/OWNER/alpha.git', 'git@github.com:owner/alpha.git', 'ssh://git@github.com/owner/alpha.git']:
            self.assertEqual(session.repo_from_remote(remote), 'owner/alpha')

    def test_reject_remote(self):
        for remote in ['https://github.com.evil.test/owner/alpha', 'https://token@github.com/owner/alpha', 'file:///tmp/alpha', 'git@github.com:owner/..']:
            with self.assertRaises(ValueError): session.repo_from_remote(remote)

    def test_detect_project(self):
        for name,p in self.projects.items(): self.assertEqual(session.route_for(self.cfg,p), name)

    def test_alias_same_destination(self):
        self.cfg['routes']['a-extra'] = self.cfg['routes']['alpha']
        self.assertEqual(session.route_for(self.cfg,self.projects['alpha']), 'alpha')

    def test_ambiguous_issue_held(self):
        self.cfg['routes']['other'] = 'owner/alpha#99'
        with self.assertRaises(ValueError): session.route_for(self.cfg,self.projects['alpha'])

    def test_unknown_project_held(self):
        del self.cfg['routes']['alpha']
        with self.assertRaises(ValueError): session.route_for(self.cfg,self.projects['alpha'])

    def test_explicit_project_outside_git(self):
        self.assertEqual(session.route_for(self.cfg,self.root,'beta'),'beta')
        with self.assertRaises(ValueError): session.route_for(self.cfg,self.root,'unknown')

    def test_three_concurrent_real_commands(self):
        children = [self.start(name,'evidence-'+name,7 if name=='beta' else 0) for name in self.projects]
        for name,p in zip(self.projects,children):
            stdout,stderr=p.communicate(timeout=20)
            self.assertEqual(p.returncode,7 if name=='beta' else 0,(stdout,stderr))
        session.sweep(self.root,self.cfg)
        jobs=self.jobs(); self.assertEqual(len(jobs),3)
        for job in jobs:
            header,body=base64.b64decode(job['data']).split(b'\n',1); h=json.loads(header)
            self.assertEqual(job['dest'],self.cfg['routes'][h['project']]); self.assertEqual(body,('evidence-'+h['project']+'\n').encode())
            self.assertEqual(h['exit'],7 if h['project']=='beta' else 0)
        self.assertEqual(len({json.loads(base64.b64decode(j['data']).split(b'\n',1)[0])['session'] for j in jobs}),3)

    def test_secret_screen_holds(self):
        p=self.start('alpha','ghp_'+'X'*36); p.communicate(timeout=20)
        self.assertEqual(p.returncode,0); self.assertEqual(self.jobs(),[])
        records=list((self.root/'sessions').glob('*/state.json'))
        self.assertEqual(out.read(records[0])['reason'],'SENSITIVE_PATTERN')

    def test_completed_sweep_and_idempotence(self):
        folder=out.rootdir(out.rootdir(self.root/'sessions')/('a'*32))
        out.save(folder/'state.json',dict(schema=1,session=folder.name,route='alpha',status='COMPLETED',exit=0))
        with (folder/'capture.log').open('xb') as f: f.write(b'recovered\n')
        (folder/'capture.log').chmod(0o600)
        session.sweep(self.root,self.cfg); session.sweep(self.root,self.cfg)
        self.assertEqual(len(self.jobs()),1); self.assertEqual(out.read(folder/'state.json')['status'],'QUEUED')

    def test_oversize_held(self):
        folder=out.rootdir(out.rootdir(self.root/'sessions')/('b'*32))
        out.save(folder/'state.json',dict(schema=1,session=folder.name,route='alpha',status='COMPLETED',exit=0))
        with (folder/'capture.log').open('xb') as f: f.truncate(out.LIMIT)
        (folder/'capture.log').chmod(0o600)
        self.assertEqual(session.stage(self.root,self.cfg,folder),'HELD'); self.assertEqual(self.jobs(),[])

    def test_existing_registry_extend_without_remap(self):
        with patch.object(session.shutil,'which',return_value='/gh'),patch.object(out,'check_private'):
            cfg=session.route_registry(self.root,{'delta':'owner/delta#4'},'/itr')
            self.assertEqual(len(cfg['routes']),4)
            with self.assertRaisesRegex(ValueError,'remapped'): session.route_registry(self.root,{'alpha':'owner/else#1'},'/itr')
            self.assertEqual(out.read(self.root/'config.json'),cfg)

    def test_delivery_exact_readback(self):
        p=self.start('gamma','verified-data'); p.communicate(timeout=20)
        session.sweep(self.root,self.cfg); job=self.jobs()[0]; data=base64.b64decode(job['data'])
        def fake(args,timeout=45):
            if args[0]=='/gh': return b'{"private":true,"visibility":"private","full_name":"owner/gamma"}'
            if args[1]=='relay': return b'Receipt: https://github.com/owner/gamma/issues/3#issuecomment-123\n'
            if args[1]=='fetch': return data
            raise AssertionError(args)
        with patch.object(out,'run',side_effect=fake) as run:
            self.assertEqual(list(out.pump(self.root,self.cfg).values()),['VERIFIED'])
            self.assertEqual(list(out.pump(self.root,self.cfg).values()),['VERIFIED'])
            self.assertEqual(run.call_count,3)

    def test_public_route_blocks_send(self):
        p=self.start('alpha','private-only'); p.communicate(timeout=20); session.sweep(self.root,self.cfg)
        with patch.object(out,'run',return_value=b'{"private":false}') as run:
            self.assertTrue(list(out.pump(self.root,self.cfg).values())[0].startswith('HELD:'))
            self.assertEqual(run.call_count,1)


if __name__ == '__main__': unittest.main(verbosity=2)
