"""One local enrollment history. No private signer material in the request."""
import base64
import re
import subprocess
import tempfile
from pathlib import Path

from primitives import encode, digest, verify, ssl

SCHEMA = """
create table custody(epoch integer primary key, pub blob unique);
insert into custody values(0,NULL);
alter table window add column challenge text;
delete from window;
update tickets set used=1 where used=0;
insert into log(ts,actor,job,result)
values(unixepoch()*1000000000,'system','-','schema4-invalidated-grants');
"""


def public_key(data):
    # Require canonical OpenSSL Ed25519 SubjectPublicKeyInfo with no suffix.
    if not re.fullmatch(rb'-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/]{59}=\n-----END PUBLIC KEY-----\n', data):
        return False
    der = base64.b64decode(data.splitlines()[1], validate=True)
    if not der.startswith(bytes.fromhex('302a300506032b6570032100')):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)/'candidate'
        p.write_bytes(data)
        try:
            return ssl('pkey','-pubin','-in',p,'-pubout') == data
        except (OSError, subprocess.SubprocessError):
            return False


def request(epoch, pub, grant):
    return dict(action='bootquay-rescue-v1', epoch=epoch, signer=digest(pub),
                boot=grant[0], package=grant[2], challenge=grant[3])


def approved(pub, body, signature):
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)/'key'
        p.write_bytes(pub)
        return verify(p, encode(body), signature)

LIVE_SCHEMA = """
alter table custody add column live integer not null default 0 check(live in (0,1));
delete from window;
update tickets set used=1 where used=0;
insert into log(ts,actor,job,result)
values(unixepoch()*1000000000,'system','-','schema5-invalidated-grants');
"""


def envelope(body, nonce):
    return dict(action='bootquay-live-v1', request=body, nonce=nonce)
