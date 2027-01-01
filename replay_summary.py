"""Validate all cells and report medians from paired observations."""
import json
from statistics import median
import sys


def require(ok):
    if not ok:
        raise ValueError('incomplete or inconsistent incident record')


def summary(path):
    with open(path) as f:
        rows = [json.loads(line) for line in f]
    arms = ('file','detached','live')
    require(len(rows)==18 and {(r['arm'],r['trial']) for r in rows}==
            {(a,i) for a in arms for i in range(6)})
    print('arm n opens replay_writes blocked_clean repair_ms return_ms replay_ms')
    for a in arms:
        group = [r for r in rows if r['arm']==a]
        opens = sum(r['key_open'] for r in group)
        writes = sum(r['replaced'] for r in group)
        held = sum(r['repair']!='restored' or r['output_hex']!='330a' for r in group)
        times = [median(r[k] for r in group)/1e6 for k in ('repair_ns','return_ns','replay_ns')]
        print(a,len(group),opens,writes,held,*('%.3f'%t for t in times))
        require(opens==(6 if a=='file' else 0) and writes==(0 if a=='live' else 6))
        require(all(r['replay']==('live-rejected' if a=='live' else 'restored') for r in group))
        require(not held and min(times)>0 and max(times[:2])<2000)


if __name__=='__main__':
    summary(sys.argv[1])
