"""Crash tests use real process exits. No production accounts or host changes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import multiprocessing
import os
import secrets
import sqlite3
import tempfile
import unittest

from ceremony import Session
from drill import Lab
from inspect_lab import inspect
import gate
import witness


def crash(lab,point):
    def stop(at):
        if at==point:
            os._exit(79)
    lab.call('revoke','4',hook=stop)


class Witness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.lab = lab = Lab(Path(temp.name))
        self.call = lab.call
        self.store = lab.vault/'authority'
        self.old = self.enroll(4)
        self.old.approve(lab.outage())

    def enroll(self,epoch,token=None):
        signer = Session(self.lab.node,epoch)
        self.addCleanup(signer.close)
        self.assertEqual(self.call('enroll-live',str(epoch-1),token=token,raw=signer.pub),'enrolled')
        return signer

    def verify(self,epoch,reason):
        with closing(sqlite3.connect(self.store.as_uri()+'?mode=ro',uri=True)) as db:
            self.assertEqual(db.execute('pragma integrity_check').fetchall(),[('ok',)])
            self.assertEqual(db.execute('select max(epoch) from custody').fetchone(),(epoch,))
            self.assertTrue(db.execute('select 1 from events where reason=?',(reason,)).fetchone())
        inspect(self.lab.node,[],'HOLD',False)
        self.assertEqual(self.lab.profile.read_bytes(),b'drift')

    def restart(self,point):
        p = multiprocessing.get_context('spawn').Process(target=crash,args=(self.lab,point))
        p.start()
        p.join(10)
        self.assertEqual(p.exitcode,79)
        p.close()

    def test_before(self):
        self.restart('before-witness')
        self.verify(4,'advanced')
        self.assertEqual(self.call('revoke','4'),'revoked')
        self.assertEqual(self.call('revoke','4'),'epoch-conflict')

    def test_after(self):
        self.restart('after-witness')
        self.assertEqual(self.call('finish',respond=lambda _:self.fail()),'stale-authority')
        self.verify(5,'stale-authority')
        self.assertEqual(self.call('history')['epoch'],5)
        self.assertEqual(self.call('sync','5',token=(self.lab.node/'officer.token').read_bytes()),'forbidden')
        self.assertEqual(self.call('sync','5'),'synchronized')
        self.assertEqual(self.call('sync','5'),'current')
        self.assertEqual(self.call('restore'),'custody-suspended')
        self.assertEqual(self.call('enroll-live','5',raw=self.old.pub),'retired-key')
        new = self.enroll(6)
        self.assertEqual(self.call('finish'),'no-window')
        new.approve(self.lab.outage())
        self.assertEqual(self.call('finish',respond=new.answer),'restored')
        self.assertEqual(self.lab.resume(),'330a')

    def test_after_local(self):
        self.restart('committed')
        self.assertEqual(self.call('sync','5'),'current')
        self.assertEqual(self.call('issue','batch'),'custody-suspended')
        self.verify(5,'advanced')

    def test_race(self):
        with ThreadPoolExecutor(8) as pool:
            events = list(pool.map(lambda _:self.call('revoke','4'),range(8)))
        self.assertCountEqual(events,['revoked']+['epoch-conflict']*7)
        self.verify(5,'advanced')

    def test_loss(self):
        old = (self.lab.node/'officer.token').read_bytes()
        (self.lab.node/'officer.token').unlink()
        new = secrets.token_hex(32).encode()
        self.assertEqual(self.call('recover-officer','4',token=old,raw=new),'forbidden')
        self.assertEqual(self.call('recover-officer','4',raw=self.lab.trustee),'invalid-replacement')
        self.assertEqual(self.call('recover-officer','4',raw=new),'officer-replaced')
        self.assertEqual(self.call('revoke','5',token=old),'forbidden')
        self.assertEqual(self.call('finish'),'no-live-signer')
        signer = self.enroll(6,new)
        signer.approve(self.lab.outage())
        self.assertEqual(self.call('finish',respond=signer.answer),'restored')
        self.assertEqual(self.lab.resume(),'330a')

    def test_outage(self):
        saved = self.store.with_name('away')
        self.store.rename(saved)
        for action in ('restore','issue','finish','sync'):
            self.assertEqual(self.call(action,respond=lambda _:self.fail()),'witness-unavailable')
        self.assertFalse(self.store.exists())
        self.assertEqual(gate.execute(self.lab.node,b'','restore'),'witness-required')
        saved.rename(self.store)
        self.assertEqual(self.call('finish',respond=self.old.answer),'restored')
        self.assertEqual(self.lab.resume(),'330a')

    def test_pre_enrollment(self):
        self.lab.db.write_bytes(self.lab.bearer)
        for op in ('rescue','issue','run','restore','finish','revoke'):
            self.assertEqual(self.call(op),'stale-authority')
        self.verify(4,'stale-authority')
        self.assertEqual(self.call('sync','3'),'epoch-conflict')
        self.assertEqual(self.call('sync','4'),'synchronized')
        self.assertEqual(self.call('rescue'),'bearer-disabled')

    def test_fork(self):
        with sqlite3.connect(self.lab.db) as db:
            db.execute("update custody set pub=x'01' where epoch=4")
        self.assertEqual(self.call('sync','4'),'divergent')
        self.assertEqual(self.call('restore'),'divergent')
        self.verify(4,'divergent')

    def test_ahead(self):
        old = self.store.read_bytes()
        self.call('revoke','4')
        self.store.write_bytes(old)
        self.assertEqual(self.call('sync','4'),'divergent')
        self.assertEqual(self.call('restore'),'divergent')

    def test_wrong_domain(self):
        (self.lab.node/'reference').write_bytes(b'unrelated')
        self.assertEqual(self.call('restore'),'wrong-domain')

    def test_joint_rollback_negative_control(self):
        saved = self.store.read_bytes(),self.lab.db.read_bytes()
        self.assertEqual(self.call('revoke','4'),'revoked')
        self.store.write_bytes(saved[0])
        self.lab.db.write_bytes(saved[1])
        self.assertEqual(self.call('finish',respond=self.old.answer),'restored')
        inspect(self.lab.node,[],'RECHECK')

    def test_healthy_queue_during_outage(self):
        self.assertEqual(self.call('finish',respond=self.old.answer),'restored')
        saved = self.store.with_name('away')
        self.store.rename(saved)
        self.assertEqual(self.call('issue','batch'),'witness-unavailable')
        inspect(self.lab.node,[],'RECHECK')
        saved.rename(self.store)
        self.assertEqual(self.lab.resume(),'330a')
