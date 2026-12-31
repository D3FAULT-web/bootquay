import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import channel
import collect
import gate
from inspect_lab import GOLD, inspect
from primitives import read
from probe import matrix


class Isolation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)/'lab'
        gate.init(self.root)
        self.dispatch = read(self.root/'dispatch.token')
        self.repair = read(self.root/'repair.token')

    def request(self):
        q = gate.execute(self.root,self.dispatch,'issue','check')
        return self.root,self.dispatch,'run','check',q['nonce'],collect.report(self.root,q)

    def test_access(self):
        self.assertEqual(6, len(list(matrix())))

    def test_wrong_enrollment(self):
        args = self.request()
        (self.root/'node.pub').write_bytes(read(self.root/'release.pub'))
        self.assertEqual(gate.execute(*args),'signature')
        inspect(self.root,[],'HOLD')

    def test_filter_unavailable(self):
        args = self.request()
        temp = self.root/'broken.py'
        for name in ('primitives.py','verifier.py'):
            (self.root/name).write_bytes(channel.WORKER.with_name(name).read_bytes())
        temp.write_text(channel.WORKER.read_text().replace('libseccomp.so.2','missing-lab-lib.so'))
        with patch('channel.WORKER',temp), patch('gate.VERIFIER',temp):
            self.assertEqual(gate.execute(*args),'offline')
            with self.assertRaises(OSError):
                collect.report(self.root,{})
            (self.root/'profile').write_bytes(b'bad')
            self.assertEqual(gate.execute(self.root,self.repair,'restore'),'appraiser-offline')
            self.assertEqual(read(self.root/'profile'),b'bad')
            inspect(self.root,[],'HOLD',False)
        self.assertEqual(gate.execute(self.root,self.repair,'restore'),'restored')
        inspect(self.root,[],'RECHECK')
        self.assertEqual(gate.execute(*self.request()),'done')
        inspect(self.root,['check'],'READY')

    def test_crash_after_pass_bytes(self):
        path = self.root/'partial.py'
        path.write_text("import os,sys\nsys.stdin.buffer.read()\nos.write(1,b'pass')\nos._exit(79)")
        with patch('gate.VERIFIER',path):
            self.assertEqual(gate.execute(*self.request()),'offline')
        inspect(self.root,[],'HOLD')

    def test_reply_cap(self):
        path = self.root/'large.py'
        path.write_text("import sys\nsys.stdin.buffer.read()\nprint('a'*5000)")
        with patch('gate.VERIFIER',path):
            self.assertEqual(gate.execute(*self.request()),'offline')
        inspect(self.root,[],'HOLD')

    def test_minimum_inputs(self):
        seen = {}
        exchange = channel.exchange

        def trace(path, role, packet):
            seen[role] = set(json.loads(packet)[0])
            return exchange(path,role,packet)

        with patch('channel.exchange',trace):
            self.assertEqual(gate.execute(*self.request()),'done')
            self.assertEqual(gate.execute(self.root,self.repair,'restore'),'restored')
        self.assertEqual(seen,dict(collect={'profile','node.key'},
                                  verify={'reference','node.pub'},
                                  repair={'reference','release.pub','image','image.sig'}))
        inspect(self.root,['check'],'RECHECK')

    def test_duplicate_challenge(self):
        q = gate.execute(self.root,self.dispatch,'issue','check')
        raw = b'{"job":"wrong",'+json.dumps(q).encode()[1:]
        p = subprocess.run(['/usr/bin/python3','-B','collect.py',self.root],input=raw,
                           capture_output=True,timeout=6)
        self.assertNotEqual(p.returncode,0)
        self.assertFalse(p.stdout)
        inspect(self.root,[],'RECHECK')

    def test_bad_package_verdict_cannot_install(self):
        (self.root/'image').write_bytes(b'untrusted')
        with patch('channel.repair',return_value=b'approved'):
            self.assertEqual(gate.execute(self.root,self.repair,'restore'),'bad-package')
        self.assertEqual(read(self.root/'profile'),GOLD)
        inspect(self.root,[],'HOLD')
