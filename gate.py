"""BootQuay local controller. Invoke from a trusted service account."""
import contextlib
import fcntl
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from primitives import digest, encode, install, read, ssl, sign, verify

import channel
import recovery
import custody

VERIFIER = channel.WORKER
ROLES = {'issue':'dispatch', 'run':'dispatch', 'restore':'repair', 'audit':'observer', 'rescue':'custodian',
         'revoke':'officer', 'enroll':'officer', 'complete':'repair', 'enroll-live':'officer', 'finish':'repair'}
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
TTL = 30
MIGRATIONS = [
    """create table state(mode text);
    insert into state values ('RECHECK');
    create table tickets(nonce text primary key,job text,boot text,issued real,used int);
    create table log(seq integer primary key,ts integer,actor text,job text,result text);
    create table jobs(job text primary key,status text,expected text);""",
    "alter table log add column evidence text default '';",
    'create table window(slot integer primary key check(slot=1), boot text, issued real, package text);',
    custody.SCHEMA, custody.LIVE_SCHEMA
]


def migrate(db):
    v = db.execute('pragma user_version').fetchone()[0]
    if v > len(MIGRATIONS):
        raise ValueError('future schema')
    for i in range(v, len(MIGRATIONS)):
        db.executescript(f'begin immediate; {MIGRATIONS[i]} pragma user_version={i+1}; commit;')


def init(root):
    root.mkdir(mode=0o700)
    (root/'out').mkdir()
    (root/'lock').touch()
    for name in ('node','release'):
        key = root/(name+'.key')
        ssl('genpkey','-algorithm','ED25519','-out',key)
        ssl('pkey','-in',key,'-pubout','-out',root/(name+'.pub'))
    data = b'fixture=linux-lab\nsecure_boot_requested=yes\nrelease=1\n'
    install(root/'profile', data)
    install(root/'image', data)
    install(root/'reference', digest(data).encode())
    install(root/'image.sig', sign(root/'release.key',data))
    (root/'release.key').unlink()
    for role in set(ROLES.values()):
        token = secrets.token_hex(32).encode()
        install(root/(role+'.token'),token)
        install(root/(role+'.hash'),digest(token).encode())
    with contextlib.closing(sqlite3.connect(root/'db')) as db:
        migrate(db)


def tick():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def policy(root, db, nonce, job, raw):
    row = db.execute('select * from tickets where nonce=?',(nonce,)).fetchone()
    if not row:
        return 'unknown'
    if row[4]:
        return 'used'
    db.execute('update tickets set used=1 where nonce=?',(nonce,))
    if row[1] != job or row[2] != BOOT:
        return 'binding'
    if not row[3] <= tick() < row[3] + TTL:
        return 'expired'
    if len(raw)>4096:
        return 'oversize'
    challenge = dict(job=job,boot=BOOT,nonce=nonce)
    try:
        verdict = channel.invoke(root, 'verify', challenge, raw, VERIFIER).decode()
        if verdict != 'pass':
            return verdict if verdict in ('ambiguous','signature','binding','drift','version',
                                          'malformed','missing','incomplete') else 'offline'
        if not recovery.corroborate(root, challenge, raw):
            return 'uncorroborated'
        if not row[3] <= tick() < row[3] + TTL:
            return 'expired'
    except (OSError, subprocess.SubprocessError, ValueError):
        return 'offline'
    try:
        data = read(root/'profile')
        if digest(data).encode()!=read(root/'reference'):
            return 'live-drift'
    except (OSError, ValueError):
        return 'unreadable'
    return data


def execute(root, token, op, job='-', nonce='', raw=b'', hook=lambda point: None, respond=None, *, vault=None):
    privileged = op in ('sync','recover-officer','history')
    role = ('observer' if op=='history' else 'trustee') if privileged else ROLES[op]
    if vault is None and (privileged or os.path.lexists(root/'witnessed')):
        return 'witness-required'
    with contextlib.ExitStack() as stack, (root/'lock').open('rb') as lock, contextlib.closing(
            sqlite3.connect(f'{root.absolute().as_uri()}/db?mode=rw',uri=True)) as db:
        end = time.monotonic()+6
        while True:
            try:
                fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise TimeoutError
                time.sleep(.01)
        db.execute('pragma synchronous=FULL')
        db.execute('pragma max_page_count=8192')
        migrate(db)
        sql = db.execute

        def record(reason, mode=None, actor=role, name=job):
            if mode:
                sql('delete from window')
                sql('update state set mode=?',(mode,))
                if mode in ('HOLD','RESTORING'):
                    sql('update tickets set used=1 where used=0')
            sql('insert into log(ts,actor,job,result,evidence) values(?,?,?,?,?)',
                (time.time_ns(),actor,name,reason,digest(raw) if raw else ''))
            db.commit()
            return reason

        if vault is not None:
            import witness
            try:
                ext = witness.open_store(stack,vault)
                result = witness.check(root,db,ext,token,op,job,raw,role,hook)
            except (OSError,sqlite3.Error,ValueError,TypeError):
                return 'witness-unavailable'
            if result is not None:
                return result
        epoch, pub, live = sql('select epoch,pub,live from custody order by epoch desc limit 1').fetchone()
        if op=='rescue' and epoch:
            return record('bearer-disabled',actor='unknown',name='-')
        if vault is None and role=='officer' and not (root/'officer.hash').exists():
            return record('not-enrolled',actor='unknown',name='-')
        if op=='rescue' and not (root/'custodian.hash').exists():
            return record('not-enrolled',actor='unknown',name='-')
        if vault is None and not hmac.compare_digest(digest(token).encode(),read(root/(role+'.hash'))):
            return record('forbidden',actor='unknown',name='-')
        if role=='officer':
            if not re.fullmatch('[0-9]{1,8}', job) or job != str(epoch):
                return record('epoch-conflict',name='-')
            if op=='revoke':
                if raw:
                    return record('unexpected-input')
                if epoch and pub is None:
                    return record('already-revoked')
                new = None
            else:
                if not epoch or pub is not None:
                    return record('revoke-first')
                if live and op!='enroll-live':
                    return record('live-required')
                if not custody.public_key(raw):
                    return record('invalid-key')
                if sql('select 1 from custody where pub=?',(raw,)).fetchone():
                    return record('retired-key')
                new = raw
            if vault is not None:
                try:
                    witness.advance(ext,epoch+1,new,op,hook)
                except sqlite3.Error:
                    return 'witness-unavailable'
            sql('insert into custody values(?,?,?)',(epoch+1,new,int(live or op=='enroll-live')))
            hook('staged')
            result = record('revoked' if new is None else 'enrolled','HOLD')
            hook('committed')
            return result
        if epoch and not pub and op in ('issue','run'):
            return record('custody-suspended','HOLD',name='-')
        if op in ('issue','run') and not re.fullmatch('[a-z0-9]{1,32}',job):
            return record('invalid-job',name='-')
        for old, expected in sql("select job,expected from jobs where status='pending'").fetchall():
            target = root/'out'/old
            if target.exists():
                if digest(read(target)) != expected:
                    return record('output-conflict','HOLD',name=old)
                sql("update jobs set status='done' where job=?",(old,))
                record('reconciled','HOLD' if sql('select mode from state').fetchone()[0]=='HOLD' else 'RECHECK',actor='system',name=old)
            else:
                sql('delete from jobs where job=?',(old,))
                record('interrupted','HOLD',actor='system',name=old)
        state = sql('select mode from state').fetchone()[0]
        if op=='audit':
            return dict(mode=state,epoch=epoch,live=bool(live),signer=digest(pub) if pub else None,events=sql('select * from log order by seq desc limit 100').fetchall())
        if op in ('restore','rescue','complete','finish'):
            if op=='complete' and live:
                return record('live-required')
            if op=='finish' and (not live or not pub):
                return record('no-live-signer')
            if op=='complete' and (not pub or len(raw)!=64):
                return record('invalid-approval')
            if op=='restore' and epoch and not pub:
                return record('custody-suspended','HOLD',name='-')
            if raw and op!='complete':
                return record('unexpected-input')
            grant = sql('select boot,issued,package,challenge from window').fetchone()
            if op!='restore' and (state!='HOLD' or not grant):
                return record('no-window')
            error, fields = recovery.package(root)
            if error:
                return record(error,'HOLD')
            image = fields['image']
            pin = recovery.fingerprint(fields)
            if op=='restore':
                try:
                    verdict = channel.repair(fields)
                except (OSError, ValueError, subprocess.SubprocessError):
                    if not epoch and not (root/'custodian.hash').exists():
                        return record('appraiser-offline','HOLD')
                    sql('delete from window')
                    grant = BOOT,tick(),pin,secrets.token_hex(32)
                    sql('insert into window values(1,?,?,?,?)',grant)
                    sql("update state set mode='HOLD'")
                    sql('update tickets set used=1 where used=0')
                    result = record('appraiser-offline')
                    return custody.request(epoch,pub,grant) if pub else result
                if verdict != b'approved':
                    return record('appraiser-disagrees','HOLD')
            elif grant[0]!=BOOT or not grant[1] <= tick() < grant[1] + TTL:
                return record('window-expired','HOLD')
            elif grant[2]!=pin:
                return record('package-changed','HOLD')
            if op=='finish':
                body = custody.envelope(custody.request(epoch,pub,grant),secrets.token_hex(32))
                # The nonce exists only under this lock. Never load it from backup.
                try:
                    raw = respond(body) if respond else b''
                    if not isinstance(raw,bytes) or len(raw)!=64:
                        raw = b''
                        return record('live-unavailable','HOLD')
                    if not custody.approved(pub,body,raw):
                        return record('live-rejected','HOLD')
                except (OSError, ValueError, subprocess.SubprocessError):
                    return record('live-unavailable','HOLD')
                hook('answered')
            if op=='complete':
                try:
                    if not custody.approved(pub,custody.request(epoch,pub,grant),raw):
                        return record('wrong-approval')
                except (OSError, subprocess.SubprocessError):
                    return record('approval-unavailable','HOLD')
            if state=='RECHECK' and not sql('select 1 from tickets where used=0').fetchone() and (root/'profile').is_file() and not (root/'profile').is_symlink():
                try:
                    if read(root/'profile') == image:
                        return record('already-restored')
                except (OSError,ValueError):
                    pass
            record(op+'-intent','RESTORING')
            hook('intent')
            if op!='restore' and not grant[1] <= tick() < grant[1] + TTL:
                return record('window-expired','HOLD')
            try:
                install(root/'profile',image)
                hook('replaced')
                if read(root/'profile')!=image:
                    raise ValueError('readback')
            except (OSError,ValueError):
                return record('restore-failed','HOLD')
            return record('restored','RECHECK')
        if sql('select 1 from jobs where job=?',(job,)).fetchone():
            return record('already-done')
        if state not in ('READY','RECHECK'):
            return record('quarantined')
        if op=='issue':
            if sql('select count(*) from tickets').fetchone()[0]>=10000:
                return record('capacity')
            nonce = secrets.token_hex(32)
            sql('insert into tickets values(?,?,?,?,0)',(nonce,job,BOOT,tick()))
            record('issued')
            return dict(job=job,nonce=nonce,boot=BOOT)
        data = policy(root,db,nonce,job,raw)
        if isinstance(data,str):
            return record(data,'HOLD')
        target = root/'out'/job
        if target.exists():
            return record('output-conflict','HOLD')
        expected = str(data.count(b'\n')).encode()+b'\n'
        sql("insert into jobs values(?,'pending',?)",(job,digest(expected)))
        record('authorized')
        hook('authorized')
        output = subprocess.run(['/usr/bin/wc','-l'],input=data,capture_output=True,
                                timeout=2,check=True).stdout
        if output!=expected:
            raise ValueError('worker')
        install(target,output)
        hook('published')
        sql("update jobs set status='done' where job=?",(job,))
        return record('done','READY')


def pipe_response(body):
    import select
    print(encode(body).decode(),flush=True)
    if not select.select([sys.stdin],[],[],3)[0]:
        raise TimeoutError
    return os.read(sys.stdin.fileno(),65)


if __name__=='__main__':
    os.umask(0o077)
    root = Path(sys.argv[1]).resolve()
    op = sys.argv[2]
    if op=='init':
        init(root)
    else:
        token = sys.stdin.buffer.readline(66).rstrip(b'\n')
        args = sys.argv[3:]
        if len(args)!={'issue':1,'audit':0,'restore':0,'rescue':0,'run':2,'enroll':1,'revoke':1,'complete':0,'finish':0,'enroll-live':1}[op]:
            sys.exit('invalid arguments')
        if op=='finish':
            value = execute(root,token,op,respond=pipe_response)
        else:
            value = execute(root,token,op,*args,raw=sys.stdin.buffer.read(4097))
        print(json.dumps(value))
        sys.exit(0 if isinstance(value,dict) or value in
                 ('done','already-done','restored','already-restored') else 2)
