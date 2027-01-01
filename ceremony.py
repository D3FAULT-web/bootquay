"""Trusted lab supervisor. Pipes carry only one approved grant and one response."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

import gate
import recovery
from collect import report
from inspect_lab import inspect
from primitives import encode

PROGRAM = Path(__file__).resolve().with_name('signer.py')


class Session:
    def __init__(self, root, epoch, mode='live', split=False):
        error, fields = recovery.package(root)
        if error:
            raise ValueError(error)
        command = ['/usr/bin/python3','-ISB','-c',PROGRAM.read_text(),
                   mode,str(epoch),recovery.fingerprint(fields),gate.BOOT]
        if split:
            if os.getuid() in (0,65534):
                raise PermissionError
            command = ['/usr/bin/sudo','-n','-u','#65534','--']+command
        self.proc = subprocess.Popen(command, stdin=-1, stdout=-1, cwd='/',
                                     env={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'})
        try:
            if not select.select([self.proc.stdout],[],[],5)[0]:
                raise TimeoutError
            info = json.loads(self.proc.stdout.readline(1024))
            self.pub = bytes.fromhex(info['pub'])
            self.uid = info['uid']
            if self.uid != (65534 if split else os.geteuid()):
                raise PermissionError
            procdir = Path('/proc')/str(info['pid'])
            ids = next(line for line in (procdir/'status').read_text().splitlines()
                       if line.startswith('Uid:')).split()[1:]
            if ids != [str(self.uid)]*4:
                raise PermissionError('kernel UID mismatch')
            self.handle = procdir/'fd'/str(info['fd'])
            if self.can_open():
                raise PermissionError('signer key accessible')
        except BaseException:
            self.close()
            raise

    def can_open(self):
        try:
            with self.handle.open('rb'):
                return True
        except PermissionError:
            return False

    def approve(self, grant):
        self.proc.stdin.write(encode(grant)+b'\n')
        self.proc.stdin.flush()

    def answer(self, message):
        if self.proc.poll() is not None:
            return b''
        result,_ = self.proc.communicate(encode(message)+b'\n',timeout=2)
        return result if self.proc.returncode==0 else b''

    def close(self):
        self.proc.stdin.close()
        if self.proc.poll() is None:
            self.proc.wait(timeout=4)
        self.proc.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.close()


def call(root, op, job='-', **kwargs):
    token = (root/(gate.ROLES[op]+'.token')).read_bytes()
    return gate.execute(root,token,op,job,**kwargs)


def expect(actual, wanted):
    if actual!=wanted:
        raise RuntimeError(actual,wanted)


def outage(root):
    # Exercise a real missing worker without removing installed code.
    import channel
    previous = channel.WORKER
    try:
        channel.WORKER = root/'absent'
        grant = call(root,'restore')
    finally:
        channel.WORKER = previous
    if not isinstance(grant,dict):
        raise RuntimeError(grant)
    return grant


def resume(root):
    q = call(root,'issue','batch')
    expect(call(root,'run','batch',nonce=q['nonce'],raw=report(root,q)),'done')
    inspect(root,['batch'],'READY')


def finish_cli(root,session):
    # Interactive CLI over anonymous pipes. Never supply tokens on argv.
    with subprocess.Popen([sys.executable,'-B',Path(gate.__file__),root,'finish'],
                          stdin=-1,stdout=-1) as p:
        p.stdin.write((root/'repair.token').read_bytes()+b'\n')
        p.stdin.flush()
        if not select.select([p.stdout],[],[],8)[0]:
            p.kill()
            raise TimeoutError
        message = json.loads(p.stdout.readline(2049))
        if not isinstance(message,dict):
            raise RuntimeError(message)
        reply = session.answer(message)
        data,_ = p.communicate(reply,timeout=8)
        expect(json.loads(data),'restored')
        expect(p.returncode,0)
        return reply


def demo(split):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)/'node'
        gate.init(root)
        (root/'profile').write_bytes(b'drift')
        with Session(root,2,split=split) as signer:
            print('controller UID',os.getuid(),'signer UID',signer.uid,'key open denied')
            expect(call(root,'revoke','0'),'revoked')
            expect(call(root,'enroll-live','1',raw=signer.pub),'enrolled')
            grant = outage(root)
            inspect(root,[],'HOLD',False)
            signer.approve(grant)
            saved = (root/'db').read_bytes()
            response = finish_cli(root,signer)
        inspect(root,[],'RECHECK')
        print('Pinned bytes restored. Rechecking workload.')
        resume(root)
        print('Fresh output verified. Restoring pre-use DB in a disposable clone.')
        import shutil
        copy = Path(tmp)/'copy'
        shutil.copytree(root,copy)
        (copy/'db').write_bytes(saved)
        (copy/'out'/'batch').unlink()
        (copy/'profile').write_bytes(b'drift')
        expect(call(copy,'finish',respond=lambda _:response),'live-rejected')
        expect((copy/'profile').read_bytes(),b'drift')
        inspect(copy,[],'HOLD',False)
        print('Copied response rejected. Profile unchanged. HOLD verified.')


if __name__=='__main__':
    if sys.argv[1:] not in ([],['--split-uid']):
        sys.exit('usage: ceremony.py [--split-uid]')
    demo(bool(sys.argv[1:]))
