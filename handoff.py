"""Disposable, synthetic CLI exercise. Never provision a real host."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from primitives import encode, sign, ssl
from inspect_lab import inspect


def generate(directory):
    directory.mkdir(mode=0o700)
    key = directory/'signing.key'
    ssl('genpkey','-algorithm','ED25519','-out',key)
    return key, ssl('pkey','-in',key,'-pubout')


def demo():
    with tempfile.TemporaryDirectory() as t:
        base = Path(t)
        root = base/'node'
        offline = base/'offline'
        offline.mkdir()
        for name in ('gate','custody','primitives','channel','recovery'):
            shutil.copyfile(name+'.py',offline/(name+'.py'))
        subprocess.run([sys.executable,'-B','gate.py',root,'init'],check=True,timeout=8)

        def call(role, op, *args, data=b'', want=None):
            cmd = offline/'gate.py' if op in ('restore','complete') else 'gate.py'
            token = (root/(role+'.token')).read_bytes()
            r = subprocess.run([sys.executable,'-B',cmd,root,op,*args],
                               input=token+b'\n'+data,capture_output=True,timeout=10)
            result = json.loads(r.stdout)
            if (want is None and not isinstance(result,dict)) or (want and result!=want):
                raise RuntimeError(op,result)
            print(op, 'challenge' if isinstance(result,dict) else result)
            return result

        (root/'profile').write_bytes(b'drift')
        for epoch in (0,2):
            key, pub = generate(base/str(epoch))
            call('officer','revoke',str(epoch),want='revoked')
            call('officer','enroll',str(epoch+1),data=pub,want='enrolled')
            body = call('repair','restore')
            signature = sign(key,encode(body))
            if not epoch:
                old = signature
        call('repair','complete',data=old,want='wrong-approval')
        inspect(root,[],'HOLD',False)
        call('repair','complete',data=signature,want='restored')
        inspect(root,[],'RECHECK')
        q = call('dispatch','issue','batch')
        report = subprocess.run([sys.executable,'-B','collect.py',root],input=encode(q),
                                capture_output=True,check=True,timeout=8).stdout
        call('dispatch','run','batch',q['nonce'],data=report,want='done')
        inspect(root,['batch'],'READY')
        print('Independent state check passed')


if __name__=='__main__':
    demo()
