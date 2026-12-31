"""Recompute actual syscall results independently of the probe runner."""
import json
import sys

rows = [json.loads(line) for line in open(sys.argv[1])]
assert len(rows) == 6
files = 'db lock node.key node.pub reference profile image image.sig release.pub'.split()
files.extend(role+'.'+ext for role in ('repair','dispatch','observer') for ext in ('hash','token'))
if 'read custodian.token' in rows[0]['results']:
    files.extend(['custodian.token','custodian.hash'])
if 'read officer.token' in rows[0]['results']:
    files.extend(['officer.token','officer.hash'])
for mode in ('ambient','filtered'):
    group = [r for r in rows if r['mode']==mode]
    assert sorted(r['role'] for r in group)==['collect','repair','verify']
    keys = {action+' '+name for name in files for action in ('read','write')}
    assert all(set(r['results'])==keys|{'socket','fork'} for r in group)
    for category in ('read','write','socket','fork'):
        codes = [v for r in group for k,v in r['results'].items() if k.split()[0]==category]
        if category=='socket' and mode=='ambient':
            assert set(codes)<={0,1,13}
        else:
            assert set(codes)==({1} if mode=='filtered' else {0})
        print(mode,category,len(codes),'allowed',codes.count(0),'denied',len(codes)-codes.count(0))
