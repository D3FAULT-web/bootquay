"""Real local processes, temporary enrollment, synthetic profiles."""
from concurrent.futures import ProcessPoolExecutor
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import gate
from collect import report
from inspect_lab import inspect, GOLD
from test_gate import killed


class Rescue(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.r = Path(tmp.name)/'lab'
        gate.init(self.r)
        self.d,self.a,self.c = [(self.r/(k+'.token')).read_bytes()
                                for k in ('dispatch','repair','custodian')]
        self.p = self.r/'profile'
        self.p.write_bytes(b'damaged')
        self.args = self.r,self.c,'rescue'

    def arm(self):
        with patch('channel.WORKER',self.r/'unavailable'):
            self.assertEqual(gate.execute(self.r,self.a,'restore'),'appraiser-offline')
        inspect(self.r,[],'HOLD',False)

    def test_credential_and_retry(self):
        self.assertEqual(gate.execute(*self.args),'no-window')
        self.arm()
        for token in (self.a,self.d):
            self.assertEqual(gate.execute(self.r,token,'rescue'),'forbidden')
        self.assertEqual(gate.execute(self.r,self.c,'issue','job'),'forbidden')
        self.assertEqual(gate.execute(*self.args,raw=b'x'),'unexpected-input')
        with ProcessPoolExecutor(4) as pool:
            futures = [pool.submit(gate.execute,*self.args) for _ in range(8)]
            self.assertCountEqual([f.result() for f in futures],['restored']+7*['no-window'])
        inspect(self.r,[],'RECHECK')

    def test_expiry_and_boot(self):
        self.arm()
        with sqlite3.connect(self.r/'db') as db:
            t = db.execute('select issued from window').fetchone()[0]
        with patch('gate.tick',return_value=t+30):
            self.assertEqual(gate.execute(*self.args),'window-expired')
        self.arm()
        with patch('gate.BOOT','another'):
            self.assertEqual(gate.execute(*self.args),'window-expired')
        self.assertEqual(self.p.read_bytes(),b'damaged')

    def test_tamper_between_operators(self):
        self.arm()
        sig = self.r/'image.sig'
        backup = sig.read_bytes()
        sig.write_bytes(bytes(64))
        self.assertEqual(gate.execute(*self.args),'bad-package')
        sig.write_bytes(backup)
        self.assertEqual(gate.execute(*self.args),'no-window')
        self.assertEqual(self.p.read_bytes(),b'damaged')
        self.arm()
        pub = self.r/'release.pub'
        pub.write_bytes(pub.read_bytes()+b'\n')
        self.assertEqual(gate.execute(*self.args),'package-changed')
        self.assertEqual(self.p.read_bytes(),b'damaged')

    def test_negative_appraisal_revokes(self):
        self.arm()
        with patch('channel.repair',return_value=b'rejected'):
            self.assertEqual(gate.execute(self.r,self.a,'restore'),'appraiser-disagrees')
        self.assertEqual(gate.execute(*self.args),'no-window')

    def test_openssl_outage(self):
        self.arm()
        with patch('primitives.ssl',side_effect=FileNotFoundError):
            self.assertEqual(gate.execute(*self.args),'openssl-unavailable')
        self.assertEqual(gate.execute(*self.args),'no-window')
        self.assertEqual(self.p.read_bytes(),b'damaged')

    def test_crash_before_and_after(self):
        for point in ('intent','replaced'):
            self.p.write_bytes(b'damaged')
            self.arm()
            p = multiprocessing.Process(target=killed,args=(point,*self.args))
            p.start()
            p.join(8)
            self.assertEqual(p.exitcode,79)
            self.assertEqual(self.p.read_bytes(),GOLD if point=='replaced' else b'damaged')
            inspect(self.r,[],'RESTORING',False)
            self.assertEqual(gate.execute(*self.args),'no-window')
            self.assertEqual(gate.execute(self.r,self.d,'issue','job'),'quarantined')
            self.arm()
            self.assertEqual(gate.execute(*self.args),'restored')
            inspect(self.r,[],'RECHECK')

    def test_old_approval_and_fresh_batch(self):
        self.p.write_bytes(GOLD)
        old = gate.execute(self.r,self.d,'issue','old')
        raw = report(self.r,old)
        self.p.write_bytes(b'drift')
        self.arm()
        self.assertEqual(gate.execute(*self.args),'restored')
        self.assertEqual(gate.execute(self.r,self.d,'run','old',old['nonce'],raw),'used')
        self.arm()
        self.assertEqual(gate.execute(*self.args),'restored')
        q = gate.execute(self.r,self.d,'issue','job')
        good = report(self.r,q)
        with patch('gate.VERIFIER',self.r/'absent'):
            self.assertEqual(gate.execute(self.r,self.d,'run','job',q['nonce'],good),'offline')
        inspect(self.r,[],'HOLD')
        self.assertEqual(gate.execute(self.r,self.a,'restore'),'restored')
        q = gate.execute(self.r,self.d,'issue','job')
        self.assertEqual(gate.execute(self.r,self.d,'run','job',q['nonce'],report(self.r,q)),'done')
        inspect(self.r,['job'],'READY')

    def test_forged_pass(self):
        self.p.write_bytes(GOLD)
        fake = self.r/'fake.py'
        fake.write_text("import sys\nsys.stdin.buffer.read()\nsys.stdout.write('pass')")
        for mode in ('empty','signature','other'):
            q = gate.execute(self.r,self.d,'issue','job')
            raw = report(self.r,q)
            if mode=='signature':
                raw = raw[:-130]+b'0'*128+b'"}'
            elif mode=='other':
                raw = report(self.r,gate.execute(self.r,self.d,'issue','other'))
            else:
                raw = b''
            with patch('gate.VERIFIER',fake):
                self.assertEqual(gate.execute(self.r,self.d,'run','job',q['nonce'],raw),
                                 'uncorroborated')
            inspect(self.r,[],'HOLD')
            self.assertEqual(gate.execute(self.r,self.a,'restore'),'restored')

    def test_legacy(self):
        (self.r/'custodian.hash').unlink()
        with sqlite3.connect(self.r/'db') as db:
            db.executescript('drop table custody; drop table window; pragma user_version=2;')
        self.arm()
        self.assertEqual(gate.execute(*self.args),'not-enrolled')
        self.assertEqual(gate.execute(self.r,self.a,'restore'),'restored')
        inspect(self.r,[],'RECHECK')

    def test_write_failure(self):
        self.arm()
        with patch('gate.install',side_effect=OSError):
            self.assertEqual(gate.execute(*self.args),'restore-failed')
        inspect(self.r,[],'HOLD',False)
        self.assertEqual(self.p.read_bytes(),b'damaged')
