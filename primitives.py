"""Bounded local file and OpenSSL operations for a disposable Linux lab."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit=4096):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('not regular')
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError('too large')
        return data


def install(path, data):
    tmp = path.with_suffix('.stage')
    tmp.unlink(missing_ok=True)
    with tmp.open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def unique(pairs):
    d = dict(pairs)
    if len(pairs) != len(d):
        raise ValueError('ambiguous')
    return d


def ssl(*args):
    return subprocess.run(['/usr/bin/openssl', *args], check=True, timeout=2,
                          capture_output=True, env={'PATH': '/usr/bin'}).stdout


def sign(key, data):
    with tempfile.TemporaryDirectory() as t:
        p = Path(t)/'message'
        p.write_bytes(data)
        return ssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', p)


def verify(pub, data, sig):
    if len(sig) != 64:
        return False
    with tempfile.TemporaryDirectory() as t:
        p = Path(t)/'message'
        s = Path(t)/'signature'
        p.write_bytes(data)
        s.write_bytes(sig)
        try:
            ssl('pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', pub,
                '-in', p, '-sigfile', s)
            return True
        except subprocess.CalledProcessError:
            return False
