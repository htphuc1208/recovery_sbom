#!/bin/bash
# Resume the SBOM-gap study after an interruption. Every step skips work already done
# (downloaded files, resolved Maven trees, content-addressed scanner results in scans/_byhash).
set -e
cd "$(dirname "$0")/../.."
docker start study-mvn >/dev/null
# drop files cut off mid-write (truncated JSON, partial downloads) so they are redone
.venv/bin/python - <<'PY'
import json, pathlib
bad = 0
for p in list(pathlib.Path("data/study/scans").rglob("*.json")) + list(pathlib.Path("data/study/work").glob("*/tree.json")):
    try:
        json.loads(p.read_text())
    except Exception:
        p.unlink(); bad += 1
for p in list(pathlib.Path("data/study/raw").rglob("*.part")) + list(pathlib.Path("tools/cache/jars").rglob("*.part")):
    p.unlink()
print("removed", bad, "incomplete files")
PY
.venv/bin/python -m study.fetch fetch main --jobs 2
.venv/bin/python -m study.inventory pilot --jobs 3
.venv/bin/python -m study.inventory main --jobs 3
.venv/bin/python -m study.scan all
echo RESUME_DONE
