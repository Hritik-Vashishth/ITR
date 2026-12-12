import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

import itr_activate as a


class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        self.root = Path(self.tmp.name)
        self.cfg = {'routes': {'alpha':'owner/alpha#1','beta':'owner/beta#2'}}
        self.projects = {}
        for name in self.cfg['routes']:
            p = self.root/name
            subprocess.run(['git','init','-q',str(p)],check=True)
            self.projects[name] = p
        os.chdir(self.root)
        self.calls = []
        self.messages = []

    def resolver(self, cfg, cwd, explicit=None):
        # Test double for the inherited session.route_for contract.
        if explicit is not None:
            if explicit not in cfg['routes']: raise ValueError('unknown route')
            return explicit
        if cwd.name not in cfg['routes']: raise ValueError('unknown checkout')
        return cwd.name

    def capture(self, route, argv):
        r = subprocess.run(argv, capture_output=True, text=True)
        self.calls.append((route, r.stdout, r.returncode))
        return r.returncode

    def console(self, lines, explicit=None):
        it = iter(lines)
        return a.console(self.cfg,self.resolver,self.capture,'/bin/sh',explicit,lambda _:next(it),self.messages.append)

    def test_git_checkout(self):
        self.assertTrue(a.checkout(self.projects['alpha']))
        self.assertFalse(a.checkout(self.root))

    def test_unknown_outside_no_run(self):
        self.console(['printf should-not-run','Disable_ITR'])
        self.assertEqual(self.calls,[])

    def test_cd_switches_projects(self):
        self.console(['cd '+str(self.projects['alpha']),'printf alpha','cd '+str(self.projects['beta']),'printf beta','Disable_ITR'])
        self.assertEqual(self.calls,[('alpha','alpha',0),('beta','beta',0)])

    def test_explicit_outside(self):
        self.console([':project alpha','printf outside','Disable_ITR'])
        self.assertEqual(self.calls,[('alpha','outside',0)])

    def test_mismatch_holds(self):
        os.chdir(self.projects['beta'])
        self.console(['printf wrong',':auto','printf right','Disable_ITR'],'alpha')
        self.assertEqual(self.calls,[('beta','right',0)])

    def test_unknown_checkout_no_fallback(self):
        p=self.root/'unknown';subprocess.run(['git','init','-q',str(p)],check=True)
        os.chdir(p)
        self.console(['printf wrong','Disable_ITR'],'alpha')
        self.assertEqual(self.calls,[])

    def test_exit_code(self):
        os.chdir(self.projects['alpha'])
        self.console(['exit 7','printf next','Disable_ITR'])
        self.assertEqual(self.calls,[('alpha','',7),('alpha','next',0)])
        self.assertIn('Command exit: 7',self.messages)

    def test_multiline(self):
        os.chdir(self.projects['alpha'])
        self.console([':begin','(','printf one','printf two',')',':end','Disable_ITR'])
        self.assertEqual(self.calls,[('alpha','onetwo',0)])

    def test_controls_not_captured(self):
        self.console([':help',':status',':project unknown',':auto','Disable_ITR'])
        self.assertEqual(self.calls,[])

    def test_interrupt_input_leaves(self):
        self.assertEqual(a.console(self.cfg,self.resolver,Mock(),'/bin/sh',read=Mock(side_effect=KeyboardInterrupt),write=self.messages.append),0)

    def test_multiline_cancel_never_executes(self):
        read=Mock(side_effect=[':begin','printf wrong',KeyboardInterrupt,'Disable_ITR'])
        self.assertEqual(a.console(self.cfg,self.resolver,self.capture,'/bin/sh',read=read,write=self.messages.append),0)
        self.assertEqual(self.calls,[])

    def test_cd_quoted_spaces(self):
        p=self.root/'with space';p.mkdir()
        self.console(['cd "'+str(p)+'"',':project beta','pwd','Disable_ITR'])
        self.assertEqual(self.calls,[('beta',str(p.resolve())+'\n',0)])


if __name__ == '__main__': unittest.main(verbosity=2)
