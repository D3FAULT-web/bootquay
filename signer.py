"""Single-use synthetic custodian. Isolated interpreter, no imports from the gate."""
import ctypes
import hashlib
import json
import os
import re
import signal
import sys
import time

sys.path.append('/usr/lib/python3/dist-packages')
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser


def require(condition):
    if not condition:
        raise ValueError('invalid ceremony')


def packet():
    raw = sys.stdin.buffer.readline(2049)
    value = json.loads(raw)
    require(len(raw) <= 2048 and raw == json.dumps(
        value, sort_keys=True, separators=(',', ':')).encode()+b'\n')
    return value, raw[:-1]


def serve():
    signal.alarm(30)
    start = time.clock_gettime(time.CLOCK_BOOTTIME)
    libc = ctypes.CDLL(None)
    require(libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0)
    mode, epoch, package, boot = sys.argv[1:]
    require(mode in ('live', 'detached') and re.fullmatch('[0-9a-f]{64}',package))
    require(boot and int(epoch)>0)
    # Anonymous key handle enables an actual open-permission test. No named key.
    fd = os.memfd_create('custody', os.MFD_CLOEXEC)
    os.fchmod(fd,0o600)
    seed = Ed25519PrivateKey.generate().private_bytes(
        ser.Encoding.Raw,ser.PrivateFormat.Raw,ser.NoEncryption())
    require(os.write(fd,seed)==32)
    del seed
    key = Ed25519PrivateKey.from_private_bytes(os.pread(fd,32,0))
    pub = key.public_key().public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo)
    print(json.dumps(dict(uid=os.geteuid(),pid=os.getpid(),fd=fd,pub=pub.hex())),flush=True)
    # Supervisor sends the approved grant separately, before the gate's nonce.
    grant, _ = packet()
    require(isinstance(grant,dict) and type(grant.get('epoch')) is int)
    challenge = grant.get('challenge')
    require(re.fullmatch('[0-9a-f]{64}',challenge))
    require(grant == dict(action='bootquay-rescue-v1', epoch=int(epoch),
                          signer=hashlib.sha256(pub).hexdigest(), boot=boot,
                          package=package, challenge=challenge))
    msg, data = packet()
    if mode == 'live':
        require(type(msg['request']['epoch']) is int)
        require(re.fullmatch('[0-9a-f]{64}',msg['nonce']))
        require(msg == dict(action='bootquay-live-v1',request=grant,nonce=msg['nonce']))
    else:
        require(msg == grant and type(msg['epoch']) is int)
    require(time.clock_gettime(time.CLOCK_BOOTTIME) < start+30)
    sys.stdout.buffer.write(key.sign(data))


if __name__=='__main__':
    try:
        serve()
    except (ValueError,KeyError,TypeError,OSError):
        sys.exit(2)
