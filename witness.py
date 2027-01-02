"""Supervised API. The vault and node paths are fixed by the supervisor."""
import hmac
import re
import sqlite3
import time
from contextlib import closing

import custody
from primitives import digest, install, read

SELECT = 'select epoch,pub,live from custody order by epoch'


def identity(root):
    return tuple(digest(read(root/name)) for name in ('node.pub','release.pub','reference'))


def history(db):
    rows = db.execute(SELECT+' limit 4097').fetchall()
    if not rows or len(rows)>4096 or rows[0]!=(0,None,0):
        raise ValueError('history')
    for i,(number,key,live) in enumerate(rows[1:],1):
        if number!=i or live not in (0,1) or live<rows[i-1][2]:
            raise ValueError('epoch')
        if key is not None and (rows[i-1][1] is not None or not isinstance(key,bytes)):
            raise ValueError('key')
    return rows


def other_roles(root):
    return {read(root/(role+'.hash')).decode() for role in
            ('observer','dispatch','repair','custodian','officer') if (root/(role+'.hash')).exists()}


def activate(root, vault, trustee):
    """Offline commissioning only. Require reviewed, live schema-5 authority."""
    if not re.fullmatch(b'[0-9a-f]{64}',trustee) or (root/'witnessed').exists():
        raise ValueError('commissioning')
    if root.resolve() in vault.resolve().parents:
        raise ValueError('restore domain')
    with closing(sqlite3.connect(root.absolute().as_uri()+'/db?mode=rw',uri=True)) as db:
        rows = history(db)
        if db.execute('pragma user_version').fetchone()!=(5,) or not rows[-1][2] or not custody.public_key(rows[-1][1] or b''):
            raise ValueError('live enrollment required')
        officer = read(root/'officer.hash').decode()
        if digest(trustee) in other_roles(root) or len(rows)>=4095:
            raise ValueError('independent trustee required')
        install(root/'witnessed',b'1')
        vault.mkdir(mode=0o700)
        with closing(sqlite3.connect(vault/'authority')) as ext:
            ext.executescript("""
                pragma synchronous=FULL;
                create table custody(epoch integer primary key, pub blob unique, live integer);
                create table config(node text, release text, reference text, officer text, trustee text);
                create table events(id integer primary key, ts integer, epoch integer, op text, reason text);
                pragma user_version=1;
            """)
            ext.executemany('insert into custody values(?,?,?)',rows)
            ext.execute('insert into config values(?,?,?,?,?)',(*identity(root),officer,digest(trustee)))
            epoch = rows[-1][0]+1
            advance(ext,epoch,None,'activate',lambda _:None)
        db.execute('insert into custody values(?,NULL,1)',(epoch,))
        suspend(db,'activated')


def suspend(db, reason):
    db.execute('delete from window')
    db.execute('update tickets set used=1')
    db.execute("update state set mode='HOLD'")
    db.execute("insert into log(ts,actor,job,result) values(?,'system','-',?)",(time.time_ns(),reason))
    db.commit()


def event(ext, epoch, op, reason):
    ext.execute('insert into events(ts,epoch,op,reason) values(?,?,?,?)',
                (time.time_ns(),epoch,op,reason))
    ext.commit()
    return reason


def open_store(stack, vault):
    if (vault/'authority').is_symlink():
        raise ValueError('path')
    ext = stack.enter_context(closing(sqlite3.connect(
        vault.absolute().as_uri()+'/authority?mode=rw',uri=True,timeout=1)))
    ext.execute('pragma synchronous=FULL')
    ext.execute('pragma max_page_count=4096')
    if ext.execute('pragma user_version').fetchone()!=(1,):
        raise ValueError('version')
    return ext


def check(root, db, ext, token, op, job, raw, role, hook):
    authoritative = history(ext)
    epoch,key,live = authoritative[-1]
    [(node,release,reference,officer,trustee)] = ext.execute('select * from config')
    def log(reason):
        return event(ext,epoch,op,reason)
    if identity(root)!=(node,release,reference) or live!=1:
        return log('wrong-domain')
    expected = {'officer':officer,'trustee':trustee}.get(role)
    if expected is None:
        expected = read(root/(role+'.hash')).decode()
    if len(token)!=64 or not hmac.compare_digest(digest(token),expected):
        return log('forbidden')
    if op=='history':
        return dict(epoch=epoch,events=ext.execute('select * from events order by id desc limit 100').fetchall())
    local = history(db)
    if local!=authoritative[:len(local)]:
        return log('divergent')
    if op=='sync':
        if job!=str(epoch) or raw:
            return log('epoch-conflict')
        if local==authoritative:
            return log('current')
        log('sync-intent')
        db.executemany('insert into custody values(?,?,?)',authoritative[len(local):])
        suspend(db,'synchronized')
        return log('synchronized')
    if local!=authoritative:
        return log('stale-authority')
    if op=='recover-officer':
        if job!=str(epoch) or not re.fullmatch(b'[0-9a-f]{64}',raw) or digest(raw) in other_roles(root) | {trustee,officer}:
            return log('invalid-replacement')
        if len(local)>=4096:
            return log('capacity')
        ext.execute('update config set officer=?',(digest(raw),))
        advance(ext,epoch+1,None,op,hook)
        db.execute('insert into custody values(?,NULL,1)',(epoch+1,))
        suspend(db,'officer-replaced')
        return 'officer-replaced'
    if op=='enroll':
        return log('live-required')
    if role=='officer' and len(local)>=4096:
        return log('capacity')
    log('generation-checked')
    return None


def advance(ext, epoch, new, op, hook):
    ext.execute('insert into custody values(?,?,1)',(epoch,new))
    hook('before-witness')
    event(ext,epoch,op,'advanced')
    hook('after-witness')


def dispatch(root, vault, token, op, **args):
    import gate
    if vault is None:
        return 'witness-unavailable'
    return gate.execute(root,token,op,vault=vault,**args)
