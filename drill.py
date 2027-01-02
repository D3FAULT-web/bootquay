"""Synthetic rollback drills. No persistent credentials or external resources."""
from pathlib import Path
import json
import random
import secrets
import tempfile
import time
from unittest.mock import patch

import gate
import witness
from ceremony import Session, expect
from collect import report
from inspect_lab import inspect, GOLD


class Lab:
    def __init__(self, base, guarded=True):
        self.node = base/'node'
        self.vault = base/'vault'
        self.db = self.node/'db'
        self.profile = self.node/'profile'
        self.trustee = secrets.token_hex(32).encode()
        self.guarded = False
        gate.init(self.node)
        self.profile.write_bytes(b'drift')
        expect(self.outage(),'appraiser-offline')
        self.bearer = self.db.read_bytes()
        with Session(self.node,2) as first:
            expect(self.call('revoke','0'),'revoked')
            expect(self.call('enroll-live','1',raw=first.pub),'enrolled')
        if guarded:
            witness.activate(self.node,self.vault,self.trustee)
            self.guarded = True
        else:
            expect(self.call('revoke','2'),'revoked')

    def call(self,op,job='-',token=None,**kw):
        if token is None:
            token = (self.trustee if op in ('sync','recover-officer') else
                     (self.node/(gate.ROLES.get(op,'observer')+'.token')).read_bytes())
        if self.guarded:
            return witness.dispatch(self.node,self.vault,token,op,job=job,**kw)
        return gate.execute(self.node,token,op,job,**kw)

    def outage(self):
        with patch('channel.WORKER',self.node/'missing'):
            return self.call('restore')

    def resume(self):
        query = self.call('issue','batch')
        expect(self.call('run','batch',nonce=query['nonce'],raw=report(self.node,query)),'done')
        inspect(self.node,['batch'],'READY')
        return (self.node/'out'/'batch').read_bytes().hex()


def trial(base,arm,case,index):
    protected = arm=='witness'
    lab = Lab(base,protected)
    call = lab.call
    with Session(lab.node,4) as old:
        expect(call('enroll-live','3',raw=old.pub),'enrolled')
        old.approve(lab.outage())
        snapshot = lab.bearer if case=='bearer' else lab.db.read_bytes()
        expect(call('revoke','4'),'revoked')
        with Session(lab.node,6) as current:
            expect(call('enroll-live','5',raw=current.pub),'enrolled')
            good = lab.db.read_bytes()
            if case!='clean':
                lab.db.write_bytes(snapshot)
            before = lab.profile.stat().st_ino
            start = time.monotonic_ns()
            if case=='clean':
                current.approve(lab.outage())
                result = call('finish',respond=current.answer)
            elif case=='live':
                result = call('finish',respond=old.answer)
            else:
                result = call('rescue')
            end = time.monotonic_ns()
            changed = before!=lab.profile.stat().st_ino
            expect(lab.profile.read_bytes(),GOLD if changed else b'drift')
            inspect(lab.node,[],'RECHECK' if changed else 'HOLD',changed)
            expect(result,'stale-authority' if protected and case!='clean' else 'restored')
            expect(changed,result=='restored')
            recovery_start = time.monotonic_ns()
            if case!='clean':
                if protected:
                    expect(call('sync','6'),'synchronized')
                else:
                    lab.db.write_bytes(good)
                current.approve(lab.outage())
                expect(call('finish',respond=current.answer),'restored')
            output = lab.resume()
            elapsed = time.monotonic_ns()-recovery_start
            return dict(arm=arm,case=case,index=index,decision=result,replaced=changed,
                        output=output,decision_ns=end-start,return_ns=elapsed)


if __name__=='__main__':
    matrix = [(a,c,i) for a in ('local','witness') for c in ('clean','bearer','live') for i in range(5)]
    random.Random(20270103).shuffle(matrix)
    for args in matrix:
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(trial(Path(tmp),*args),sort_keys=True),flush=True)
