from concurrent.futures import ThreadPoolExecutor
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import gate
from ceremony import Session, call, outage, resume
from inspect_lab import inspect
from primitives import encode


def die(root, at, pipe):
    def answer(body):
        # Parent owns the actual child process. Pass the challenge over a pipe.
        pipe.send(body)
        return pipe.recv()
    def stop(stage):
        if stage==at:
            os._exit(78)
    call(root,'finish',respond=answer,hook=stop)


class Live(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.r = Path(directory.name)/'node'
        gate.init(self.r)
        self.profile = self.r/'profile'
        self.profile.write_bytes(b'drift')
        self.signer = self.enroll(0)
        self.grant = outage(self.r)

    def enroll(self,epoch):
        signer = Session(self.r,epoch+2)
        self.addCleanup(signer.close)
        self.assertEqual(call(self.r,'revoke',str(epoch)),'revoked')
        self.assertEqual(call(self.r,'enroll-live',str(epoch+1),raw=signer.pub),'enrolled')
        return signer

    def held(self):
        inspect(self.r,[],'HOLD',False)
        self.assertEqual(self.profile.read_bytes(),b'drift')

    def test_scope(self):
        self.signer.approve(self.grant)
        self.assertNotEqual(outage(self.r),self.grant)
        self.assertEqual(call(self.r,'finish',respond=self.signer.answer),'live-unavailable')
        self.held()

    def test_duplicate_fields(self):
        self.signer.approve(self.grant)
        def bad(body):
            raw = b'{"nonce":"x",'+encode(body)[1:]+b'\n'
            return self.signer.proc.communicate(raw,timeout=3)[0]
        self.assertEqual(call(self.r,'finish',respond=bad),'live-unavailable')
        self.assertEqual(self.signer.proc.returncode,2)
        self.held()

    def test_access(self):
        self.assertFalse(self.signer.can_open())
        self.assertEqual(gate.execute(self.r,(self.r/'observer.token').read_bytes(),
                                      'finish',respond=lambda _:self.fail()),'forbidden')
        self.assertEqual(call(self.r,'complete',raw=b'x'*64),'live-required')
        self.assertEqual(call(self.r,'rescue'),'bearer-disabled')
        self.assertEqual(call(self.r,'revoke','2'),'revoked')
        self.assertEqual(call(self.r,'enroll','3',raw=self.signer.pub),'live-required')
        self.held()

    def test_lost_signer(self):
        self.signer.proc.kill()
        self.signer.proc.wait(timeout=3)
        self.assertEqual(call(self.r,'finish',respond=self.signer.answer),'live-unavailable')
        self.held()
        self.assertEqual(call(self.r,'finish'),'no-window')
        new = self.enroll(2)
        new.approve(outage(self.r))
        self.assertEqual(call(self.r,'finish',respond=new.answer),'restored')
        resume(self.r)

    def test_expiry(self):
        with patch('gate.tick',side_effect=[100,129,130]):
            self.signer.approve(outage(self.r))
            self.assertEqual(call(self.r,'finish',respond=self.signer.answer),'window-expired')
        self.held()

    def test_race(self):
        self.signer.approve(self.grant)
        with ThreadPoolExecutor(6) as pool:
            results = list(pool.map(lambda _:call(self.r,'finish',respond=self.signer.answer),range(6)))
        self.assertCountEqual(results,['restored']+['no-window']*5)
        inspect(self.r,[],'RECHECK')

    def test_crash_answered(self):
        self.crash('answered')
        self.assertEqual(call(self.r,'finish',respond=lambda _:self.response),'live-rejected')
        self.held()

    def test_crash_intent(self):
        self.crash('intent')
        self.assertEqual(call(self.r,'finish',respond=lambda _:self.response),'no-window')
        inspect(self.r,[],'RESTORING',False)
        self.assertEqual(self.profile.read_bytes(),b'drift')
        self.assertEqual(call(self.r,'issue','batch'),'quarantined')
        new = self.enroll(2)
        new.approve(outage(self.r))
        self.assertEqual(call(self.r,'finish',respond=new.answer),'restored')
        resume(self.r)

    def crash(self,at):
        self.signer.approve(self.grant)
        ctx = multiprocessing.get_context('spawn')
        parent,child = ctx.Pipe()
        p = ctx.Process(target=die,args=(self.r,at,child))
        p.start()
        child.close()
        with parent:
            self.assertTrue(parent.poll(5))
            self.response = self.signer.answer(parent.recv())
            parent.send(self.response)
        p.join(6)
        self.assertEqual(p.exitcode,78)

    def test_migration(self):
        with sqlite3.connect(self.r/'db') as db:
            db.executescript('alter table custody drop column live; pragma user_version=4;')
        audit = call(self.r,'audit')
        self.assertFalse(audit['live'])
        self.assertEqual(audit['epoch'],2)
        self.assertEqual(call(self.r,'complete',raw=b'x'*64),'no-window')
        self.assertEqual(call(self.r,'finish'),'no-live-signer')
        self.held()
