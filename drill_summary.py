"""Recompute matched samples. Reject duplicates, missing trials and bad effects."""
import json
from statistics import median
import sys

rows = []
for source in sys.argv[1:]:
    with open(source) as f:
        batch = [json.loads(line) for line in f]
    expected = {(a,c,i) for a in ('local','witness') for c in ('clean','bearer','live') for i in range(5)}
    for r in batch:
        expected.remove((r['arm'],r['case'],r['index']))
        held = r['arm']=='witness' and r['case']!='clean'
        if (r['decision']!=('stale-authority' if held else 'restored') or
                r['replaced'] is not (not held) or r['output']!='330a' or
                min(r['decision_ns'],r['return_ns'])<=0):
            raise ValueError(r)
    if expected:
        raise ValueError(expected)
    rows.extend(batch)
print('arm case writes/n median_decision_ms median_return_ms max_return_ms jobs')
for arm in ('local','witness'):
    for case in ('clean','bearer','live'):
        sample = [r for r in rows if (r['arm'],r['case'])==(arm,case)]
        times = [r['return_ns']/1e6 for r in sample]
        writes = sum(r['replaced'] for r in sample)
        decision = median(r['decision_ns'] for r in sample)/1e6
        print(arm,case,f'{writes}/{len(sample)}',f'{decision:.2f}',f'{median(times):.2f}',
              f'{max(times):.2f}',len(sample))
