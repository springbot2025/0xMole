#!/bin/sh
# Install the pinned real engine into the demo's ignored local tools directory.
set -eu
DEMO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHON_BIN=${PYTHON_BIN:-python3}
"$PYTHON_BIN" - "$DEMO_DIR" <<'PY'
import hashlib
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

commit = "ebfc85bb5fdff500081ce693760a7a5f9b46b609"  # Zircolite v4.0.1
expected_sha256 = "75c206706e7972a840ba3a5ff0b55d6571de0e6e77ae9bab2512e1644efda457"
tools = Path(sys.argv[1]) / ".tools"
source = tools / "zircolite"
tools.mkdir(exist_ok=True)
if source.exists():
    marker = source / ".mole-source-commit"
    if not marker.is_file() or marker.read_text().strip() != commit:
        raise SystemExit("Existing .tools/zircolite has a different source; choose a clean tools directory.")
else:
    archive = tools / "zircolite-source.zip"
    url = f"https://codeload.github.com/wagga40/Zircolite/zip/{commit}"
    if not archive.exists():
        with urllib.request.urlopen(url, timeout=60) as response:
            archive.write_bytes(response.read())
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected_sha256:
        raise SystemExit("Zircolite source archive checksum mismatch.")
    with zipfile.ZipFile(archive) as zipped:
        zipped.extractall(tools)
    shutil.move(str(tools / f"Zircolite-{commit}"), source)
    (source / ".mole-source-commit").write_text(commit + "\n")
PY
"$PYTHON_BIN" -m venv "$DEMO_DIR/.tools/zircolite-venv"
"$DEMO_DIR/.tools/zircolite-venv/bin/python" -m pip install \
    -r "$DEMO_DIR/../参赛者初始Docker/requirements.txt" "$DEMO_DIR/.tools/zircolite"
printf '%s\n' 'Zircolite installed locally. Run: python3 -m demo --zircolite required --review mock'
