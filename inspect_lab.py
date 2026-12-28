"""Read-only oracle. No imports from the controller or its verifier."""
import sqlite3
import subprocess
import sys
from pathlib import Path

GOLD = b'fixture=linux-lab\nsecure_boot_requested=yes\nrelease=1\n'


def inspect(root, expected, mode, clean=True):
    files = {f.name:f.read_bytes() for f in (root/'out').iterdir() if not f.name.endswith('.stage')}
    if files != {k:b'3\n' for k in expected}:
        raise RuntimeError(files)
    if clean and (root/'profile').read_bytes()!=GOLD:
        raise RuntimeError('profile changed')
    with sqlite3.connect(root.absolute().as_uri()+'/db?mode=ro',uri=True) as db:
        if db.execute('pragma integrity_check').fetchall()!=[('ok',)]:
            raise RuntimeError('db')
        if db.execute('select mode from state').fetchone()!=(mode,):
            raise RuntimeError('state mismatch')
        jobs = dict(db.execute('select job,status from jobs'))
        if jobs!={k:'done' for k in expected}:
            raise RuntimeError(jobs)
        for job in expected:
            if db.execute("select count(*) from log where job=? and result in ('done','reconciled')",
                          (job,)).fetchone()!=(1,):
                raise RuntimeError('completion count')
    if clean:
        subprocess.run(['/usr/bin/openssl','pkeyutl','-verify','-pubin','-inkey',root/'release.pub',
                        '-rawin','-in',root/'profile','-sigfile',root/'image.sig'],
                       check=True,capture_output=True,timeout=2)


if __name__=='__main__':
    inspect(Path(sys.argv[1]),sys.argv[3:],sys.argv[2])
    print('Independent state check passed')
