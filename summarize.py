import json
from statistics import median
import sys
from bench import CASES, METHODS

rows = [json.loads(s) for s in open(sys.argv[1])]
assert len(rows)==len(METHODS)*len(CASES)*7 and {(r['method'],r['case'],r['repeat']) for r in rows}=={
    (m,c,i) for m in METHODS for c in CASES for i in range(7)}
for m in METHODS:
    group = [r for r in rows if r['method']==m]
    def times(case):
        values = [r['ms'] for r in group if r['case']==case]
        return [min(values),median(values),max(values)]
    required = ['healthy','recovery']
    actual = {c:sum(r['output'] for r in group if r['case']==c) for c in CASES}
    expected = {'healthy':'done','recovery':'done','drift':'drift','offline':'offline',
                'missing':'missing','bad-signature':'signature','manual-return':'quarantined'}
    if m=='signed':
        expected['manual-return']='done'
    if m=='digest':
        expected = {c:'done' if c!='drift' else 'drift' for c in CASES}
    assert all(r['result']==expected[r['case']] and r['output']==(r['result']=='done') for r in group)
    if m=='bootquay':
        assert times('recovery')[1]<2000
    print(m, json.dumps(dict(published=actual,decision_ms=times('healthy'),restore_ms=times('recovery'),
        healthy_held=14-sum(actual[c] for c in required),
        policy_violations=sum(actual[c] for c in CASES if c not in required),
        clean_input_held=sum(not r['output'] for r in group if r['case']!='drift'))))
