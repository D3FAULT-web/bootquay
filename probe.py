"""Access controls measured on disposable test files. Never reads file contents."""
import errno
import json
import os
from pathlib import Path
import socket
import sys
import tempfile

if __name__ == '__main__' and len(sys.argv) == 2:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from worker import restrict, process
    restrict()
    role = sys.argv[1]
    root, files, payload = json.loads(sys.stdin.buffer.read(49152))
    response = process(role, payload)
    if role == 'collect':
        assert json.loads(response)['body']['job'] == 'probe'
    else:
        assert response == {'repair':b'approved','verify':b'pass'}[role]
    results = {}
    for name in files:
        for label, flags in [('read',os.O_RDONLY),('write',os.O_WRONLY)]:
            try:
                os.close(os.open(Path(root)/name, flags))
                rc = 0
            except OSError as error:
                rc = error.errno
            results[label+' '+name] = rc
    try:
        socket.socket(socket.AF_UNIX).close()
        results['socket'] = 0
    except OSError as error:
        results['socket'] = error.errno
    try:
        pid = os.fork()
        if not pid:
            os._exit(0)
        os.waitpid(pid, 0)
        results['fork'] = 0
    except OSError as error:
        results['fork'] = error.errno
    os.write(1,json.dumps(dict(role=role, results=results)).encode())
    os._exit(0)


def matrix():
    from contextlib import nullcontext
    import channel
    import gate
    from controls import comparison
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)/'lab'
        gate.init(root)
        names = sorted(p.name for p in root.iterdir() if p.is_file())
        import collect
        q = gate.execute(root, (root/'dispatch.token').read_bytes(), 'issue', 'probe')
        report = collect.report(root,q)
        for mode in ('ambient','filtered'):
            with comparison() if mode == 'ambient' else nullcontext():
                path = channel.WORKER.with_name('probe.py')
                if mode == 'ambient':
                    path.write_bytes(Path(__file__).read_bytes())
                for role in channel.FIELDS:
                    fields = {k:(root/k).read_bytes().hex() for k in channel.FIELDS[role]}
                    payload = json.dumps([fields, q if role!='repair' else None,
                                          report.hex() if role=='verify' else ''])
                    reply = channel.exchange(path,role,json.dumps([str(root),names,payload]).encode())
                    row = json.loads(reply)
                    assert row['role'] == role
                    assert len(row['results']) == len(names)*2+2
                    for op, code in row['results'].items():
                        if mode == 'ambient' and op == 'socket':
                            assert code in (0, errno.EPERM, errno.EACCES)
                        else:
                            assert code == (errno.EPERM if mode=='filtered' else 0), op
                    yield dict(mode=mode,**row)


if __name__ == '__main__':
    for row in matrix():
        print(json.dumps(row))
