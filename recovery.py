"""Controller-side checks. Never parse an untrusted report in the controller."""
import re
import subprocess
from primitives import read, encode, digest, verify


def corroborate(root, challenge, raw):
    body = dict(challenge, version=1, node='rack-01',
                measurement=read(root/'reference').decode('ascii'))
    prefix = b'{"body":' + encode(body) + b',"signature":"'
    match = re.fullmatch(re.escape(prefix) + rb'([0-9a-f]{128})"}\n?', raw)
    return bool(match and verify(root/'node.pub', encode(body),
                                 bytes.fromhex(match[1].decode())))


def package(root):
    try:
        fields = {k:read(root/k) for k in ('reference','release.pub','image','image.sig')}
    except (OSError, ValueError):
        return 'package-unreadable', None
    if digest(fields['image']).encode() != fields['reference']:
        return 'bad-package', None
    try:
        if not verify(root/'release.pub', fields['image'], fields['image.sig']):
            return 'bad-package', None
    except (OSError, subprocess.SubprocessError):
        return 'openssl-unavailable', None
    return None, fields


def fingerprint(fields):
    return digest(encode({k:v.hex() for k,v in fields.items()}))
