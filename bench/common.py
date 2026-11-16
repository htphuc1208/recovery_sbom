from __future__ import annotations
import json
from pathlib import Path
from vera import config

BENCH = config.DATA / "bench"
BENCH.mkdir(parents=True, exist_ok=True)


def save_json(obj, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=1))


def load_json(path):
    return json.loads(Path(path).read_text())


def sample_dir(eco: str, sample: str) -> Path:
    """Directory of a benchmark sample: set B (containers), set A (dev/test) or set H (hold-out collected for v2)."""
    if eco == "container":
        return BENCH / "B" / sample
    d = BENCH / "A" / eco / sample
    return d if d.exists() else BENCH / "H" / eco / sample
