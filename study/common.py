from __future__ import annotations
import json
import re
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "study"
RAW = DATA / "raw"            # downloaded SBOM / POM / JAR (gitignored)
WORK = DATA / "work"          # per-release Maven work dirs (mounted in the container as /study/work)
INV = DATA / "inventory"      # reference inventory, labels, variants (small, kept)
SCANS = DATA / "scans"        # scanner outputs
RESULTS = ROOT / "results" / "study"
TOOLS = ROOT / "tools"
CENTRAL = "https://repo1.maven.org/maven2"
MVN_CONTAINER = "study-mvn"

PLACEHOLDER = re.compile(r"^(unknown|noassertion|none|null|unspecified|n/a|-|\*|)$|\$\{", re.I)
DEFAULT_SCOPES = ("compile", "provided", "runtime", "system")   # cyclonedx-maven-plugin defaults (no test)


def key_of(g: str, a: str, v: str) -> str:
    return f"{g}__{a}__{v}".replace("/", "_")


def save(obj, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=False))


def load(path: Path):
    return json.loads(Path(path).read_text())


def is_placeholder(v) -> bool:
    return v is None or bool(PLACEHOLDER.search(str(v).strip()))


def is_range(v) -> bool:
    return bool(v) and bool(re.match(r"^[\[\(].*[\]\)]$", str(v).strip()))


def parse_purl(p: str | None) -> dict | None:
    """Minimal purl parser: {type, namespace, name, version, qualifiers, canonical(bool)}."""
    if not p or not p.startswith("pkg:"):
        return None
    s = p[4:].lstrip("/")
    q = {}
    if "#" in s:
        s = s.split("#", 1)[0]
    if "?" in s:
        s, qs = s.split("?", 1)
        for kv in qs.split("&"):
            if "=" in kv:
                k, v = kv.split("=", 1)
                q[k.lower()] = unquote(v)
    ver = None
    if "@" in s:
        s, ver = s.rsplit("@", 1)
        ver = unquote(ver)
    parts = s.split("/")
    if len(parts) < 2:
        return None
    t = parts[0].lower()
    name = unquote(parts[-1])
    ns = "/".join(unquote(x) for x in parts[1:-1]) or None
    canonical = p.startswith("pkg:") and not p.startswith("pkg:/") and parts[0] == t
    return {"type": t, "namespace": ns, "name": name, "version": ver, "qualifiers": q, "canonical": canonical}


def canon_purl(g: str, a: str, v: str | None, typ: str | None = None, classifier: str | None = None) -> str:
    s = f"pkg:maven/{g}/{a}" + (f"@{v}" if v else "")
    q = []
    if classifier:
        q.append(f"classifier={classifier}")
    if typ and typ not in ("jar", "bundle", "maven-plugin"):
        q.append(f"type={typ}")
    return s + ("?" + "&".join(q) if q else "")
