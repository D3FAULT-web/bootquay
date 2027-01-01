import concurrent.futures
import json
import multiprocessing as mp
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import gate
from collect import report
from inspect_lab import inspect, GOLD
from primitives import read, sign, encode


def killed(point,*args):
    gate.execute(*args,hook=lambda p: os._exit(79) if p==point else None)


class Lab(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.r = Path(t.name)/'lab'
        gate.init(self.r)
        self.d = read(self.r/'dispatch.token')
        self.a = read(self.r/'repair.token')
        self.o = read(self.r/'observer.token')
        self.q = self.issue('one')
        self.raw = report(self.r,self.q)
        self.args = (self.r,self.d,'run','one',self.q['nonce'],self.raw)

    def issue(self,job):
        return gate.execute(self.r,self.d,'issue',job)

    def restore(self):
        return gate.execute(self.r,self.a,'restore')

    def reject(self,why,data=None):
        self.assertEqual(gate.execute(*self.args[:-1],self.raw if data is None else data),why)
        self.assertEqual(self.issue('next'),'quarantined')
        inspect(self.r,[],'HOLD',False)

    def test_concurrency(self):
        with concurrent.futures.ProcessPoolExecutor(6) as pool:
            results = [pool.submit(gate.execute,*self.args) for _ in range(12)]
            self.assertCountEqual([p.result() for p in results],['done']+['already-done']*11)
        inspect(self.r,['one'],'READY')

    def test_roles(self):
        for token,op in [(self.a,'run'),(self.d,'restore'),(self.d,'audit'),(self.o,'issue'),(b'','run')]:
            self.assertEqual(gate.execute(self.r,token,op),'forbidden')
        self.assertEqual(self.issue('../path'),'invalid-job')
        inspect(self.r,[],'RECHECK')

    def test_duplicate(self):
        self.reject('ambiguous',b'{"body":{},'+self.raw[1:])

    def test_empty(self):
        self.reject('missing',b'')

    def test_short(self):
        self.reject('incomplete',b'{"valid":true}')

    def test_limit(self):
        self.reject('oversize',b' '*4097)

    def test_signature(self):
        self.reject('signature',self.raw.replace(b'rack-01',b'rack-02'))

    def test_version(self):
        body = json.loads(self.raw)['body']
        body['version']=2
        self.reject('version',encode(dict(body=body,signature=sign(self.r/'node.key',encode(body)).hex())))

    def test_expiry(self):
        with patch('gate.tick',return_value=gate.tick()+31):
            self.reject('expired')

    def test_reboot(self):
        with patch('gate.BOOT','next'):
            self.reject('binding')

    def test_offline(self):
        with patch('gate.VERIFIER',self.r/'absent'):
            self.reject('offline')
            self.assertEqual(self.restore(),'restored')
        inspect(self.r,[],'RECHECK')

    def test_wrong_nonce(self):
        self.reject('binding',report(self.r,self.issue('other')))

    def test_replay(self):
        with concurrent.futures.ProcessPoolExecutor(1) as pool:
            self.assertEqual(pool.submit(gate.execute,*self.args).result(),'done')
        self.assertEqual(gate.execute(*self.args),'already-done')
        self.assertEqual(gate.execute(self.r,self.d,'run','two',self.q['nonce'],self.raw),'used')
        inspect(self.r,['one'],'HOLD')

    def test_changed_after_report(self):
        (self.r/'profile').write_bytes(b'new')
        self.reject('live-drift')

    def test_symlink(self):
        p = self.r/'profile'
        p.unlink()
        p.symlink_to(self.r/'image')
        self.reject('unreadable')
        self.assertEqual(self.restore(),'restored')
        self.assertFalse(p.is_symlink())
        inspect(self.r,[],'RECHECK')

    def test_package(self):
        (self.r/'image.sig').write_bytes(b'x'*64)
        (self.r/'profile').write_bytes(b'old')
        self.assertEqual(self.restore(),'bad-package')
        self.assertEqual(read(self.r/'profile'),b'old')
        inspect(self.r,[],'HOLD',False)

    def test_rollback(self):
        (self.r/'profile').write_bytes(b'release=2\n')
        self.reject('drift',report(self.r,self.q))
        self.assertEqual(self.restore(),'restored')
        self.assertEqual(self.restore(),'already-restored')
        inspect(self.r,[],'RECHECK')
        self.reject('used')
        self.assertEqual(self.restore(),'restored')
        q = self.issue('two')
        self.assertEqual(gate.execute(self.r,self.d,'run','two',q['nonce'],report(self.r,q)),'done')
        inspect(self.r,['two'],'READY')

    def crash(self,point,*args):
        p = mp.get_context('fork').Process(target=killed,args=(point,*args))
        p.start()
        p.join(8)
        self.assertEqual(p.exitcode,79)

    def test_recovery_kill(self):
        for point in ('intent','replaced'):
            (self.r/'profile').write_bytes(b'old')
            self.crash(point,self.r,self.a,'restore')
            self.assertEqual(self.issue('two'),'quarantined')
            inspect(self.r,[],'RESTORING',point=='replaced')
            self.assertEqual(self.restore(),'restored')
            inspect(self.r,[],'RECHECK')

    def test_before_output(self):
        self.crash('authorized',*self.args)
        self.assertEqual(gate.execute(*self.args),'quarantined')
        inspect(self.r,[],'HOLD')
        self.assertEqual(self.restore(),'restored')
        inspect(self.r,[],'RECHECK')

    def test_after_output(self):
        self.crash('published',*self.args)
        inode = (self.r/'out'/'one').stat().st_ino
        self.assertEqual(gate.execute(*self.args),'already-done')
        self.assertEqual(inode,(self.r/'out'/'one').stat().st_ino)
        inspect(self.r,['one'],'RECHECK')

    def test_migration(self):
        db = sqlite3.connect(':memory:')
        db.executescript(gate.MIGRATIONS[0]+"pragma user_version=1; insert into log(result) values('old')")
        gate.migrate(db)
        gate.migrate(db)
        self.assertEqual(db.execute('select result,evidence from log').fetchone(),('old',''))
        db.execute('pragma user_version=6')
        self.assertRaises(ValueError,gate.migrate,db)
        db.close()

    def test_backup_restore_image(self):
        backup = {name:read(self.r/name) for name in ('image','image.sig')}
        (self.r/'image').write_bytes(b'wrong')
        self.assertEqual(self.restore(),'bad-package')
        (self.r/'profile').unlink()
        for name,data in backup.items():
            gate.install(self.r/name,data)
        self.assertEqual(self.restore(),'restored')
        inspect(self.r,[],'RECHECK')

    def test_missing_profile(self):
        (self.r/'profile').unlink()
        self.reject('unreadable')

    def test_freshness_at_verdict(self):
        with patch('gate.tick',side_effect=[gate.tick(),gate.tick()+31]):
            self.reject('expired')

    def test_old_ticket_after_repair(self):
        pending = self.issue('two')
        self.reject('missing',b'')
        self.assertEqual(self.restore(),'restored')
        result = gate.execute(self.r,self.d,'run','two',pending['nonce'],report(self.r,pending))
        self.assertEqual(result,'used')
        inspect(self.r,[],'HOLD')
