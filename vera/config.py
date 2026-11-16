from __future__ import annotations
import os
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

DATA = ROOT / "data"
CACHE_DB = DATA / "cache" / "http_cache.sqlite"
LLM_CACHE_DB = DATA / "cache" / "llm_cache.sqlite"
OSV_DIR = DATA / "osv"
RESULTS = ROOT / "results"
FIGURES = ROOT / "figures"

LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "")
LLM_API_KEY = os.environ.get("LLM_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "claude-opus-5")
# Models on the gateway that support tool calling (verified 2026-11-12)
AGENT_MODELS = ["claude-opus-5", "Qwen/Qwen3.5-122B-A10B-FP8", "Qwen/Qwen3.6-35B-A3B-FP8", "Qwen/Qwen3.5-35B-A3B-FP8"]
# Offline mode: only serve HTTP from cache (for reproducible experiments)
OFFLINE = os.environ.get("VERA_OFFLINE", "0") == "1"

for d in (DATA / "cache", OSV_DIR, RESULTS, FIGURES):
    d.mkdir(parents=True, exist_ok=True)


def reference_now() -> float:
    """'Today' for an SBOM that carries no timestamp. v1 used the wall clock, so results on such SBOMs drifted with
    the day of the run (26 of the 32 Maven samples have no timestamp). The analysis is relative to the vulnerability
    snapshot anyway, so the snapshot date is used; VERA_NOW=<ISO date> overrides it.
    15:00 UTC is when the v1 experiments ran on the snapshot day (2026-11-12): candidate probabilities are shown to
    the LLM rounded to 3 decimals, and with this hour every cached v1 agent conversation replays exactly."""
    from datetime import datetime, timezone
    iso = os.environ.get("VERA_NOW")
    if not iso and (OSV_DIR / "SNAPSHOT_DATE").exists():
        iso = (OSV_DIR / "SNAPSHOT_DATE").read_text().strip() + "T15:00:00+00:00"
    if iso:
        try:
            return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return datetime.now(timezone.utc).timestamp()
