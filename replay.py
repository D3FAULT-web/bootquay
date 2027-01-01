"""Matched synthetic incident. Every replay starts from an actual quiescent snapshot."""
import json
from pathlib import Path
import random
import tempfile
import time

import gate
from ceremony import Session, call, expect, outage, resume
from handoff import generate
from inspect_lab import inspect, GOLD
from primitives import encode, sign


def trial(root, arm, index):
    gate.init(root)
    profile = root/'profile'
    db = root/'db'
    profile.write_bytes(b'drift')
    session = None
    start = time.monotonic_ns()
    try:
        if arm=='file':
            key,pub = generate(root.parent/'signer')
            with key.open('rb'):
                accessible = True
        else:
            session = Session(root,2,arm)
            pub = session.pub
            accessible = session.can_open()
        live = arm=='live'
        expect(call(root,'revoke','0'),'revoked')
        expect(call(root,'enroll-live' if live else 'enroll','1',raw=pub),'enrolled')
        grant = outage(root)
        snapshot = db.read_bytes()
        if session:
            session.approve(grant)
        responses = []

        def reply(body):
            responses.append(session.answer(body) if session else sign(key,encode(body)))
            return responses[-1]

        result = call(root,'finish',respond=reply) if live else call(root,'complete',raw=reply(grant))
        expect(result,'restored')
        inspect(root,[],'RECHECK')
        repaired = time.monotonic_ns()
        resume(root)
        ready = time.monotonic_ns()
        out = root/'out'/'batch'
        job = out.read_bytes().hex()
        out.unlink()
        db.write_bytes(snapshot)
        profile.write_bytes(b'drift')
        inspect(root,[],'HOLD',False)
        old = profile.stat().st_ino
        before = time.monotonic_ns()
        replay = (call(root,'finish',respond=lambda _:responses[0]) if live
                  else call(root,'complete',raw=responses[0]))
        end = time.monotonic_ns()
        changed = profile.stat().st_ino!=old
        expect(profile.read_bytes(),GOLD if changed else b'drift')
        inspect(root,[],'RECHECK' if changed else 'HOLD',changed)
        return dict(arm=arm,trial=index,key_open=accessible,repair=result,output_hex=job,
                    replay=replay,replaced=changed,repair_ns=repaired-start,
                    return_ns=ready-repaired,replay_ns=end-before)
    finally:
        if session:
            session.close()


if __name__=='__main__':
    cases = [(a,i) for i in range(6) for a in ('file','detached','live')]
    random.Random(20270102).shuffle(cases)
    for a,i in cases:
        with tempfile.TemporaryDirectory() as t:
            print(json.dumps(trial(Path(t)/'node',a,i),sort_keys=True),flush=True)
