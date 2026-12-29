"""Trusted bootstrap. No request bytes are parsed before confinement."""
import ctypes as c
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import sys

sys.path.extend([str(Path(__file__).resolve().parent), '/usr/lib/python3/dist-packages'])
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from primitives import digest, encode, unique
from verifier import appraise


def restrict():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_AS, (192 << 20, 192 << 20))
    # Initialize provider and lazy imports using an unrelated ephemeral key.
    tmp = Ed25519PrivateKey.generate()
    tmp.public_key().verify(tmp.sign(b''), b'')
    hashlib.sha256(b'')
    if len(os.listdir('/proc/self/task')) != 1:
        raise RuntimeError('threaded bootstrap')
    for fd in map(int, os.listdir('/proc/self/fd')):
        if fd > 2:
            try:
                os.close(fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
    lib = c.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(lib.seccomp_init(0x00050000 | errno.EPERM))
    if not ctx:
        raise RuntimeError('filter unavailable')
    allowed = ('read write close exit exit_group brk mmap munmap mremap madvise '
               'futex clock_gettime getrandom getpid gettid rt_sigreturn '
               'rt_sigprocmask sigaltstack sched_yield')
    for name in allowed.split():
        number = lib.seccomp_syscall_resolve_name(name.encode())
        if number < 0 or lib.seccomp_rule_add(ctx, 0x7fff0000, number, 0):
            raise RuntimeError(name)
    if lib.seccomp_load(ctx):
        raise RuntimeError('filter load failed')
    lib.seccomp_release(ctx)


def valid(key, data, signature):
    pub = load_pem_public_key(key)
    if not isinstance(pub, Ed25519PublicKey):
        return False
    try:
        pub.verify(signature, data)
        return True
    except InvalidSignature:
        return False


def process(role, packet):
    fields, challenge, raw = json.loads(packet, object_pairs_hook=unique)
    values = {k:bytes.fromhex(v) for k,v in fields.items()}
    if role == 'collect':
        if challenge is None:
            challenge = json.loads(bytes.fromhex(raw), object_pairs_hook=unique)
        if (type(challenge) is not dict or set(challenge) != {'job','boot','nonce'}
                or not re.fullmatch('[a-z0-9]{1,32}', challenge['job'])
                or not re.fullmatch('[0-9a-f]{64}', challenge['nonce'])
                or not re.fullmatch('[0-9a-f-]{36}', challenge['boot'])):
            raise ValueError('challenge')
        body = dict(challenge, version=1, node='rack-01', measurement=digest(values['profile']))
        key = load_pem_private_key(values['node.key'], password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError('key')
        return encode(dict(body=body, signature=key.sign(encode(body)).hex()))
    if role == 'verify':
        return appraise(values, challenge, bytes.fromhex(raw), valid).encode()
    if role == 'repair':
        image = values['image']
        if digest(image).encode() == values['reference'] and valid(
                values['release.pub'], image, values['image.sig']):
            return b'approved'
        return b'rejected'
    raise ValueError('role')


if __name__ == '__main__':
    restrict()
    reply = process(sys.argv[1], sys.stdin.buffer.read(49153))
    os.write(1, reply)
    os._exit(0)
