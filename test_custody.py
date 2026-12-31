from concurrent.futures import ProcessPoolExecutor
import multiprocessing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import gate
from handoff import generate
from inspect_lab import inspect
from primitives import encode, sign
from test_gate import killed


class Custody(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)/'node'
        gate.init(self.root)
        self.key, self.pub = generate(Path(tmp.name)/'external')
        self.token = {r:(self.root/(r+'.token')).read_bytes() for r in set(gate.ROLES.values())}
        self.profile = self.root/'profile'
        self.profile.write_bytes(b'drift')

    def call(self, op, job='-', data=b''):
        return gate.execute(self.root,self.token[gate.ROLES[op]],op,job,raw=data)

    def start(self):
        self.assertEqual(self.call('revoke','0'),'revoked')
        self.assertEqual(self.call('enroll','1',self.pub),'enrolled')

    def request(self):
        with patch('channel.WORKER', self.root/'gone'):
            return self.call('restore')

    def test_rotation(self):
        self.assertEqual(self.call('enroll','0',self.pub),'revoke-first')
        self.start()
        old = sign(self.key,encode(self.request()))
        self.assertEqual(self.call('revoke','2'),'revoked')
        self.assertEqual(self.call('restore'),'custody-suspended')
        self.assertEqual(self.call('rescue'),'bearer-disabled')
        self.assertEqual(self.call('revoke','3'),'already-revoked')
        self.assertEqual(self.call('enroll','3',self.pub),'retired-key')
        self.assertEqual(self.call('enroll','3',self.pub+b'\n'),'invalid-key')
        new, pub = generate(self.root.parent/'replacement')
        self.assertEqual(self.call('enroll','3',pub),'enrolled')
        self.assertEqual(self.call('revoke','2'),'epoch-conflict')
        self.assertEqual(self.call('complete',data=old),'no-window')
        body = self.request()
        self.assertEqual(self.call('complete',data=sign(self.key,encode(body))),'wrong-approval')
        self.assertEqual(self.call('complete',data=old),'wrong-approval')
        self.assertEqual(self.profile.read_bytes(),b'drift')
        self.assertEqual(self.call('complete',data=sign(new,encode(body))),'restored')
        inspect(self.root,[],'RECHECK')

    def test_replaced_request(self):
        self.start()
        old = sign(self.key,encode(self.request()))
        self.request()
        self.assertEqual(self.call('complete',data=old),'wrong-approval')
        self.assertEqual(self.profile.read_bytes(),b'drift')
        inspect(self.root,[],'HOLD',False)

    def test_race(self):
        self.start()
        sig = sign(self.key,encode(self.request()))
        with ProcessPoolExecutor(4) as pool:
            fs = [pool.submit(gate.execute,self.root,self.token['repair'],'complete',raw=sig)
                  for _ in range(8)]
            self.assertCountEqual([f.result() for f in fs],['restored']+['no-window']*7)
        inspect(self.root,[],'RECHECK')

    def test_crash(self):
        self.start()
        sig = sign(self.key,encode(self.request()))
        for point, epoch in [('staged',2),('committed',3)]:
            p = multiprocessing.get_context('fork').Process(target=killed,
                args=(point,self.root,self.token['officer'],'revoke','2'))
            p.start()
            p.join(8)
            self.assertEqual(p.exitcode,79)
            audit = self.call('audit')
            self.assertEqual(audit['epoch'],epoch)
            self.assertEqual(sum(e[4]=='revoked' for e in audit['events']),epoch-1)
            with sqlite3.connect(self.root/'db') as db:
                self.assertEqual(db.execute('select count(*) from window').fetchone()[0],3-epoch)
        self.assertEqual(self.call('complete',data=sig),'invalid-approval')
        inspect(self.root,[],'HOLD',False)
        self.assertEqual(self.profile.read_bytes(),b'drift')

    def test_delay(self):
        self.start()
        with patch('gate.tick',side_effect=[200,229,230]):
            sig = sign(self.key,encode(self.request()))
            self.assertEqual(self.call('complete',data=sig),'window-expired')
        self.assertEqual(self.profile.read_bytes(),b'drift')
        self.assertEqual(self.call('complete',data=sig),'no-window')
        inspect(self.root,[],'HOLD',False)

    def test_role(self):
        for role in ('repair','observer','dispatch','custodian'):
            self.assertEqual(gate.execute(self.root,self.token[role],'revoke','0'),'forbidden')
        self.assertEqual(self.call('audit')['epoch'],0)

    def test_v3(self):
        self.request()
        with sqlite3.connect(self.root/'db') as db:
            db.executescript('drop table custody; alter table window drop column challenge; pragma user_version=3;')
        self.assertEqual(self.call('rescue'),'no-window')
        self.start()
        self.assertEqual(self.call('audit')['epoch'],2)

    def test_preserve_output_and_retire_ticket(self):
        from collect import report
        from inspect_lab import GOLD
        self.profile.write_bytes(GOLD)
        q = self.call('issue','prior')
        self.assertEqual(gate.execute(self.root,self.token['dispatch'],'run','prior',
                                      q['nonce'],report(self.root,q)),'done')
        outstanding = self.call('issue','pending')
        raw = report(self.root,outstanding)
        self.start()
        self.assertEqual(self.call('restore'),'restored')
        self.assertEqual(gate.execute(self.root,self.token['dispatch'],'run','pending',
                                      outstanding['nonce'],raw),'used')
        inspect(self.root,['prior'],'HOLD')

    def test_reconciliation_cannot_clear_handoff_hold(self):
        from collect import report
        from inspect_lab import GOLD
        self.profile.write_bytes(GOLD)
        q = self.call('issue','prior')
        p = multiprocessing.get_context('fork').Process(target=killed,
            args=('published',self.root,self.token['dispatch'],'run','prior',q['nonce'],report(self.root,q)))
        p.start()
        p.join(8)
        self.assertEqual(p.exitcode,79)
        self.start()
        self.assertEqual(self.call('issue','next'),'quarantined')
        inspect(self.root,['prior'],'HOLD')
        self.assertEqual(self.call('restore'),'restored')
        inspect(self.root,['prior'],'RECHECK')
