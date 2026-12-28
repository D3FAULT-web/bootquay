"""No writes to the profile, trust store or decision database."""
import json
from pathlib import Path
import sys
from primitives import read, digest, encode, sign


def report(root, challenge):
    body = dict(challenge, version=1, node='rack-01',
                measurement=digest(read(root/'profile')))
    return encode(dict(body=body, signature=sign(root/'node.key', encode(body)).hex()))


if __name__ == '__main__':
    print(report(Path(sys.argv[1]), json.loads(sys.stdin.buffer.read(1024))).decode())
