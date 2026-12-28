"""Independent evidence appraisal. The caller owns freshness and policy."""
import json
import re
import sys
from pathlib import Path
from primitives import encode, read, unique, verify


def appraise(root, challenge, raw):
    if not raw:
        return 'missing'
    try:
        obj = json.loads(raw, object_pairs_hook=unique)
        if type(obj) != dict or set(obj) != {'body', 'signature'}:
            return 'incomplete'
        b = obj['body']
        if type(b) != dict or set(b) != {'version','node','job','nonce','boot','measurement'}:
            return 'incomplete'
        if type(b['version']) != int or not re.fullmatch('[0-9a-f]{128}', obj['signature']):
            return 'malformed'
        if not verify(root/'node.pub', encode(b), bytes.fromhex(obj['signature'])):
            return 'signature'
        if b['version'] != 1:
            return 'version'
        if b['node'] != 'rack-01' or any(b[k] != v for k,v in challenge.items()):
            return 'binding'
        if b['measurement'] != read(root/'reference').decode():
            return 'drift'
        return 'pass'
    except (ValueError, TypeError, RecursionError) as e:
        return 'ambiguous' if str(e) == 'ambiguous' else 'malformed'


if __name__ == '__main__':
    print(appraise(Path(sys.argv[1]), json.loads(sys.argv[2]), sys.stdin.buffer.read(4097)))
