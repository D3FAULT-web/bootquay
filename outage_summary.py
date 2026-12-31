"""Check every trial and recompute medians in milliseconds."""
import json
from statistics import median
import sys

rows = [json.loads(line) for line in open(sys.argv[1])]
methods = ['filtered','direct','dual']
cases = ['normal','outage','damage','alone']
assert len(rows)==72 and {(r['method'],r['case'],r['rep']) for r in rows}=={
    (m,c,i) for m in methods for c in cases for i in range(6)}
for m in methods:
    for c in cases:
        group = [r for r in rows if (r['method'],r['case'])==(m,c)]
        first = ('bad-package' if c=='damage' else 'restored'
                 if c=='normal' or m=='direct' else 'appraiser-offline')
        last = 'restored' if m=='dual' and c=='outage' else first
        for r in group:
            assert r['first']==first and r['last']==last
            assert r['restored'] is (last=='restored') and r['attempt_ns']>0
            if c in ('normal','outage'):
                assert r['resume_ns']>0
            else:
                assert r['resume_ns'] is None
        def ms(k):
            a = [r[k] for r in group if r[k] is not None]
            return [round(f(a)/1e6,3) for f in (min,median,max)] if a else None
        if m=='dual' and last=='restored':
            assert ms('attempt_ns')[1]<2000
        print(m,c,'restored',sum(r['restored'] for r in group),
              'attempt_ms',ms('attempt_ns'),'return_ms',ms('resume_ns'))
