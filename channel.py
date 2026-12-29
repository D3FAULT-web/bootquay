"""Controller side of a one-shot bounded pipe. No paths supplied by clients."""
import os
from pathlib import Path
import selectors
import subprocess
import time
from primitives import encode, read

WORKER = Path(__file__).resolve().with_name('worker.py')
FIELDS = {'collect': ('profile', 'node.key'),
          'verify': ('reference', 'node.pub'),
          'repair': ('reference', 'release.pub', 'image', 'image.sig')}


def exchange(program, role, packet):
    if len(packet) > 49152:
        raise ValueError('packet too large')
    command = ['/usr/bin/python3', '-ISB', program, role]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, close_fds=True, env={'LC_ALL':'C.UTF-8'},
                          bufsize=0) as p, selectors.DefaultSelector() as sel:
        try:
            end = time.monotonic() + 3
            sel.register(p.stdin, selectors.EVENT_WRITE)
            sel.register(p.stdout, selectors.EVENT_READ)
            result = bytearray()
            while sel.get_map():
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError('worker')
                for key, _ in sel.select(left):
                    if key.fileobj is p.stdin:
                        packet = packet[os.write(key.fd, packet[:4096]):]
                        if not packet:
                            sel.unregister(p.stdin)
                            p.stdin.close()
                    else:
                        chunk = os.read(key.fd, 4097)
                        if not chunk:
                            sel.unregister(p.stdout)
                        result.extend(chunk)
                        if len(result) > 4096:
                            raise ValueError('oversize reply')
            if p.wait(timeout=max(0, end-time.monotonic())) or not result:
                raise OSError('worker unavailable')
            return bytes(result)
        finally:
            if p.poll() is None:
                p.kill()


def invoke(root, role, challenge=None, raw=b'', program=None):
    fields = {name:read(root/name) for name in FIELDS[role]}
    return exchange(program or WORKER, role, encode([
        {k:v.hex() for k,v in fields.items()}, challenge, raw.hex()]))


def repair(fields):
    return exchange(WORKER, 'repair', encode([
        {k:v.hex() for k,v in fields.items()}, None, '']))
