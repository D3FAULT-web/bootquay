"""Deterministic order, random disposable keys. All times are local."""
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
from time import perf_counter_ns as clock
from unittest.mock import patch

import gate
from collect import report
from handoff import generate
from inspect_lab import inspect, GOLD
from primitives import digest, encode, install, sign

METHODS = ['static','replace','detached']
CASES = ['lost','inherited','clean','delayed']


def trial(method, case, rep):
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)/'node'
        gate.init(r)
        tokens = {k:(r/(k+'.token')).read_bytes() for k in set(gate.ROLES.values())}
        previous = tokens['custodian']
        replacement = secrets.token_hex(32).encode()
        key, pub = generate(Path(t)/'replacement')
        detached = method=='detached'

        def act(op, *args, data=b''):
            return gate.execute(r,tokens[gate.ROLES[op]],op,*args,raw=data)

        (r/'profile').write_bytes(b'drift')
        with patch('channel.WORKER',r/'absent'):
            assert act('restore')=='appraiser-offline'
            with sqlite3.connect(r/'db') as db:
                old = db.execute('select boot,package,challenge from window').fetchone()
            inherited = dict(action='bootquay-rescue-v1',epoch=2,signer=digest(pub),
                             boot=old[0],package=old[1],challenge=old[2])
            start = clock()
            if detached:
                assert act('revoke','0')=='revoked'
                assert act('enroll','1',data=pub)=='enrolled'
            elif method=='replace':
                install(r/'custodian.hash',digest(replacement).encode())
                tokens['custodian'] = replacement
            change = clock()-start
            if case=='lost':
                result = gate.execute(r,previous,'rescue')
            elif case=='inherited':
                result = act('complete',data=sign(key,encode(inherited))) if detached else act('rescue')
            else:
                with patch('gate.tick',side_effect=[100,101,130 if case=='delayed' else 102]):
                    body = act('restore')
                    result = act('complete',data=sign(key,encode(body))) if detached else act('rescue')
            elapsed = clock()-start
            profile = (r/'profile').read_bytes()
            assert profile in (GOLD,b'drift')
            fixed = profile==GOLD
            assert fixed==(result=='restored')
            inspect(r,[],'RECHECK' if fixed else 'HOLD',fixed)
        resume = None
        if case=='clean' and fixed:
            start = clock()
            q = act('issue','fresh')
            assert act('run','fresh',q['nonce'],data=report(r,q))=='done'
            resume = clock()-start
            inspect(r,['fresh'],'READY')
        return dict(method=method,case=case,rep=rep,changed=fixed,result=result,
                    change_ns=change,attempt_ns=elapsed,resume_ns=resume)


if __name__=='__main__':
    order = METHODS[:]
    for rep in range(6):
        for case in CASES:
            for method in order:
                print(json.dumps(trial(method,case,rep)),flush=True)
            order = order[1:]+order[:1]
