"""Derive counts from observed file effects. Reject incomplete trial grids."""
from itertools import product
import json
from statistics import median
import sys

methods = ['static','replace','detached']
cases = ['lost','inherited','clean','delayed']
expected = set(product(methods,cases,range(6)))
with open(sys.argv[1]) as f:
    rows = [json.loads(line) for line in f]
for r in rows:
    expected.remove((r['method'],r['case'],r['rep']))
    assert type(r['changed']) is bool and r['changed']==(r['result']=='restored')
    assert 0 < r['change_ns'] <= r['attempt_ns']
    assert (r['resume_ns'] is not None)==(r['case']=='clean' and r['changed'])
assert not expected
for method in methods:
    data = [r for r in rows if r['method']==method]
    counts = {c:sum(r['changed'] for r in data if r['case']==c) for c in cases}
    violations = sum(counts.values())-counts['clean']
    clean = [r for r in data if r['case']=='clean' and r['changed']]
    times = {k:round(median(r[k+'_ns'] for r in clean)/1e6,3)
             for k in ('change','attempt','resume')}
    print(method, 'restored', counts, 'violations', violations,
          'valid held',6-len(clean),'clean medians ms',times)
    assert len(clean)==6
    assert counts['delayed']==0
    if method=='detached':
        assert violations==0 and times['attempt']<2000
