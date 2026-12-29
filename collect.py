"""Trusted launcher for a read-only snapshot collector."""
from pathlib import Path
import sys
import channel


def report(root, challenge):
    return channel.invoke(root, 'collect', challenge)


if __name__ == '__main__':
    # Parse external challenge only in the filtered child.
    from primitives import read, encode
    root = Path(sys.argv[1])
    fields = {k:read(root/k).hex() for k in channel.FIELDS['collect']}
    raw = sys.stdin.buffer.read(1025)
    if len(raw) > 1024:
        sys.exit(2)
    print(channel.exchange(channel.WORKER, 'collect',
          encode([fields,None,raw.hex()])).decode())
