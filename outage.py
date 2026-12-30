"""Synthetic incident comparison. Test controls are excluded from the CLI."""
import json
import tempfile
from contextlib import nullcontext
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import patch

import channel
import gate
from collect import report
from inspect_lab import GOLD, inspect


def trial(method, case, rep):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)/'lab'
        gate.init(root)
        tokens = {k:(root/(k+'.token')).read_bytes()
                  for k in ('repair','custodian','dispatch')}

        def act(op,*args):
            return gate.execute(root,tokens[gate.ROLES[op]],op,*args)

        q = act('issue','original')
        raw = report(root,q)
        (root/'profile').write_bytes(b'drift')
        assert act('run','original',q['nonce'],raw)=='live-drift'
        if case=='damage':
            (root/'image.sig').write_bytes(bytes(64))
        path = channel.WORKER if case=='normal' else root/'missing-worker'
        # Single-operator control retains mandatory controller signature, pin,
        # journal, durable install, ticket invalidation and fresh admission.
        control = patch('channel.repair',return_value=b'approved')
        with patch('channel.WORKER',path), patch('gate.VERIFIER',path), (
                control if method=='direct' else nullcontext()):
            start = perf_counter_ns()
            first = last = act('restore')
            if method=='dual' and case!='alone' and first=='appraiser-offline':
                last = act('rescue')
            elapsed = perf_counter_ns()-start
            profile = (root/'profile').read_bytes()
            assert profile in (GOLD,b'drift')
            fixed = profile==GOLD
            inspect(root,[],'RECHECK' if fixed else 'HOLD',fixed)
            if fixed and case!='normal':
                assert act('run','probe',act('issue','probe')['nonce'],raw)=='offline'
                inspect(root,[],'HOLD')
        # Workers return here. Include re-arming a hold from the outage probe.
        resume = None
        if case in ('normal','outage'):
            back = perf_counter_ns()
            if case=='outage':
                assert act('restore')=='restored'
            fresh = act('issue','next')
            assert act('run','next',fresh['nonce'],report(root,fresh))=='done'
            resume = perf_counter_ns()-back
            inspect(root,['next'],'READY')
        return dict(method=method, case=case, rep=rep, first=first, last=last,
                    restored=fixed, attempt_ns=elapsed, resume_ns=resume)


if __name__=='__main__':
    order = ['filtered','direct','dual']
    for i in range(6):
        for case in ('normal','outage','damage','alone'):
            for method in order:
                print(json.dumps(trial(method,case,i)),flush=True)
            order = order[1:]+order[:1]
