"""Rebuild the CLI distribution from a fixed set of source files."""
from zipfile import ZipFile, ZipInfo
from pathlib import Path
import sys

with ZipFile(sys.argv[1],'w') as z:
    for name in ('gate.py','witness.py','drill.py','custody.py','recovery.py','worker.py','channel.py','primitives.py','collect.py','verifier.py','handoff.py','ceremony.py','signer.py','demo.py','inspect_lab.py'):
        z.writestr(ZipInfo(name),Path(name).read_bytes())
