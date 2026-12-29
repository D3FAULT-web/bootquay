"""Test-only matched control. Generate a temporary copy without seccomp."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
from unittest.mock import patch
import channel
import gate


@contextmanager
def comparison():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'worker.py'
        original = channel.WORKER.read_text()
        start = original.index('    lib = c.CDLL')
        end = original.index('def valid(')
        path.write_text(original[:start] + '\n\n' + original[end:])
        for name in ('primitives.py','verifier.py'):
            (path.parent/name).write_bytes(channel.WORKER.with_name(name).read_bytes())
        with patch.object(channel, 'WORKER', path), patch.object(gate, 'VERIFIER', path):
            yield
