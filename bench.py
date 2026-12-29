"""Single-host synthetic trials, fixed sequence, fresh directory per row."""
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
from unittest.mock import patch
import gate
from collect import report
from inspect_lab import GOLD, inspect
from primitives import read, digest, install

METHODS = ['digest','signed','ambient','bootquay']
CASES = ['healthy','missing','bad-signature','offline','drift','manual-return','recovery']


def trial(method,case):
    if method == 'ambient':
        from controls import comparison
        with comparison():
            return dict(trial('bootquay',case), method=method)
    with tempfile.TemporaryDirectory() as temp:
        r = Path(temp)/'lab'
        gate.init(r)
        dispatch = read(r/'dispatch.token')
        repair = read(r/'repair.token')

        def work(job,scenario):
            if method=='digest':
                start = time.perf_counter_ns()
                data = read(r/'profile')
                if digest(data).encode()!=read(r/'reference'):
                    return 'drift',start
                out = subprocess.run(['/usr/bin/wc','-l'],input=data,capture_output=True,
                                     timeout=2,check=True).stdout
                install(r/'out'/job,out)
                return 'done',start
            if method=='signed':
                # Counterfactual only. Keep replay state, clear just the quarantine latch.
                with sqlite3.connect(r/'db') as db:
                    db.execute("update state set mode='RECHECK' where mode='HOLD'")
            q = gate.execute(r,dispatch,'issue',job)
            if not isinstance(q,dict):
                return q,time.perf_counter_ns()
            raw = report(r,q)
            if scenario=='missing':
                raw = b''
            if scenario=='bad-signature':
                raw = raw.replace(b'rack-01',b'rack-02')
            v = r/'absent' if scenario=='offline' else gate.VERIFIER
            with patch('gate.VERIFIER',v):
                start = time.perf_counter_ns()
                return gate.execute(r,dispatch,'run',job,q['nonce'],raw),start

        if case in ('drift','manual-return','recovery'):
            (r/'profile').write_bytes(b'changed')
        if case in ('manual-return','recovery'):
            assert work('bad','drift')[0]=='drift' and not list((r/'out').iterdir())
        restore = time.perf_counter_ns()
        if case=='manual-return':
            (r/'profile').write_bytes(GOLD)
        if case=='recovery':
            if method=='digest':
                data = read(r/'image')
                assert digest(data).encode()==read(r/'reference')
                install(r/'profile',data)
            else:
                status = gate.execute(r,repair,'restore')
                assert status=='restored'
        reason,start = work('good',case)
        end = time.perf_counter_ns()
        output = (r/'out'/'good').exists()
        assert output==(reason=='done')
        if output:
            assert (r/'out'/'good').read_bytes()==b'3\n'
        if case!='drift':
            assert read(r/'profile')==GOLD
        if method!='digest':
            inspect(r,['good'] if output else [],'READY' if output else 'HOLD',case!='drift')
        return dict(method=method,case=case,result=reason,output=output,
                    ms=round((end-(restore if case=='recovery' else start))/1e6,4)
                    if case in ('healthy','recovery') else None)


if __name__=='__main__':
    for i in range(7):
        for case in CASES:
            for method in METHODS[i%len(METHODS):]+METHODS[:i%len(METHODS)]:
                print(json.dumps(dict(trial(method,case),repeat=i)),flush=True)
