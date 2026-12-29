set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
unset PYTHONOPTIMIZE
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -m venv --without-pip "$tmp/venv"
source "$tmp/venv/bin/activate"
python3 -V
openssl version
python3 -c "import sqlite3; print(sqlite3.sqlite_version)"
/usr/bin/python3 -ISB -c 'import sys; sys.path.append("/usr/lib/python3/dist-packages"); import cryptography; print(sys.version, cryptography.__version__)'
python3 access_summary.py evidence/v2/access.jsonl > "$tmp/access"
diff -u evidence/v2/access.txt "$tmp/access"
python3 probe.py > "$tmp/live"
python3 access_summary.py "$tmp/live"
python3 -m unittest -v
python3 summarize.py evidence/v2/raw.jsonl > "$tmp/summary"
diff -u evidence/v2/summary.txt "$tmp/summary"
python3 bench.py > "$tmp/data"
python3 summarize.py "$tmp/data"
python3 build.py "$tmp/a.zip"
python3 build.py "$tmp/b.zip"
cmp "$tmp/a.zip" "$tmp/b.zip"
sha256sum "$tmp/a.zip" | cut -d' ' -f1
python3 -m zipfile -e "$tmp/a.zip" "$tmp/clean"
(cd "$tmp/clean" && python3 demo.py)
