import json
from pathlib import Path
import subprocess
import sys
import tempfile


def call(program,*args,data=b'',rc=0):
    p = subprocess.run([sys.executable,'-B',program,*args],input=data,capture_output=True,timeout=10)
    if p.returncode!=rc:
        raise RuntimeError((p.stdout,p.stderr))
    return p.stdout


with tempfile.TemporaryDirectory() as t:
    root = Path(t)/'lab'
    call('gate.py',root,'init')

    def cli(role,op,*args,raw=b'',rc=0):
        data = (root/(role+'.token')).read_bytes()+b'\n'+raw
        return json.loads(call('gate.py',root,op,*args,data=data,rc=rc))

    def batch(job,rc=0):
        q = cli('dispatch','issue',job)
        raw = call('collect.py',root,data=json.dumps(q).encode())
        print(job,cli('dispatch','run',job,q['nonce'],raw=raw,rc=rc))

    batch('first')
    (root/'profile').write_bytes(b'unapproved fixture\n')
    batch('second',2)
    print(cli('dispatch','issue','second',rc=2))
    # Remove the worker only from an isolated copy of the runtime.
    import shutil
    offline = Path(t)/'offline'
    offline.mkdir()
    for name in ('gate.py','custody.py','recovery.py','channel.py','primitives.py'):
        shutil.copyfile(name,offline/name)
    for role,op,rc in [('repair','restore',2),('custodian','rescue',0)]:
        token = (root/(role+'.token')).read_bytes()+b'\n'
        print(json.loads(call(offline/'gate.py',root,op,data=token,rc=rc)))
    print(call('inspect_lab.py',root,'RECHECK','first').decode().strip())
    batch('second')
    print(call('inspect_lab.py',root,'READY','first','second').decode().strip())
    print([r[4] for r in reversed(cli('observer','audit')['events'])])
