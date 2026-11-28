"""Run osv-scanner, Grype and Trivy (pinned binaries, offline databases) on every SBOM variant.

    python -m study.scan pilot|main|all [--jobs 3] [--variants pub,canon,...]

Alerts are (groupId:artifactId lower-case, canonical vulnerability id) pairs. Canonical id: the smallest CVE among
the advisory's aliases (union over the OSV Maven database bundled with osv-scanner), else the smallest GHSA id.
Alerts on the release itself (the SBOM subject) are dropped: the study is about the dependencies.
Output: scans/<key>/<variant>.<scanner>.json = {"alerts": [[ga, id, version]], "n_packages": int|None}
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from study.common import INV, SCANS, TOOLS, save, load, parse_purl
from study.fetch import samples

BIN = TOOLS / "bin"
CACHE = TOOLS / "cache"
VARIANTS = ("pub", "canon", "ref", "fixD1", "fixD2", "fixD3", "fixD23", "fixall")
SCANNERS = ("osv", "grype", "trivy")
ENV = {**os.environ, "GRYPE_DB_CACHE_DIR": str(CACHE / "grype"), "GRYPE_DB_AUTO_UPDATE": "false",
       "GRYPE_DB_VALIDATE_AGE": "false", "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "false",
       "GRYPE_CHECK_FOR_APP_UPDATE": "false",
       "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(CACHE / "osv")}


@lru_cache(maxsize=1)
def alias_map() -> dict[str, str]:
    p = CACHE / "alias_maven.json"
    if p.exists():
        return json.loads(p.read_text())
    parent: dict[str, str] = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    with zipfile.ZipFile(CACHE / "osv" / "osv-scalibr" / "Maven" / "all.zip") as z:
        for n in z.namelist():
            a = json.loads(z.read(n))
            ids = [a["id"]] + list(a.get("aliases") or [])
            for x in ids[1:]:
                parent[find(x)] = find(ids[0])
            find(ids[0])
    groups: dict[str, list] = {}
    for x in list(parent):
        groups.setdefault(find(x), []).append(x)
    out = {}
    for members in groups.values():
        cves = sorted(m for m in members if m.startswith("CVE-"))
        gh = sorted(m for m in members if m.startswith("GHSA-"))
        c = cves[0] if cves else (gh[0] if gh else sorted(members)[0])
        for m in members:
            out[m] = c
    p.write_text(json.dumps(out))
    return out


def canon(ids) -> str:
    am = alias_map()
    cs = sorted({am.get(i, i) for i in ids if i})
    cves = [c for c in cs if c.startswith("CVE-")]
    return cves[0] if cves else cs[0]


def _ga_from(name: str | None, purl: str | None) -> str | None:
    pp = parse_purl(purl)
    if pp and pp["type"] == "maven" and pp["namespace"]:
        return f"{pp['namespace']}:{pp['name']}".lower()
    if name and ":" in name:
        return name.lower()
    return None


def run_osv(files: list[Path]) -> dict[str, dict]:
    with tempfile.TemporaryDirectory() as t:
        out = Path(t) / "r.json"
        cmd = [str(BIN / "osv-scanner"), "scan", "source", "--offline-vulnerabilities", "--format", "json",
               "--output-file", str(out)]
        for f in files:
            cmd += ["-L", str(f)]
        p = subprocess.run(cmd, capture_output=True, text=True, env=ENV, timeout=600)
        res = {str(f): {"alerts": [], "n_packages": None} for f in files}
        for line in p.stderr.splitlines():          # "Scanned <file> file and found N packages"
            if line.startswith("Scanned ") and " found " in line:
                fn = line.split(" ")[1]
                try:
                    n = int(line.rsplit("found ", 1)[1].split()[0])
                except ValueError:
                    continue
                if fn in res:
                    res[fn]["n_packages"] = n
        if not out.exists():
            for f in files:
                res[str(f)]["error"] = p.stderr[-300:]
            return res
        j = json.loads(out.read_text())
    for r in j.get("results") or []:
        src = r["source"]["path"]
        tgt = res.setdefault(src, {"alerts": [], "n_packages": None})
        for pk in r.get("packages") or []:
            ga = _ga_from(pk["package"].get("name"), pk["package"].get("purl"))
            for g in pk.get("groups") or []:
                tgt["alerts"].append([ga, canon(list(g.get("ids") or []) + list(g.get("aliases") or [])),
                                      pk["package"].get("version")])
    return res


def run_grype(f: Path) -> dict:
    with tempfile.TemporaryDirectory() as t:
        out = Path(t) / "g.json"
        p = subprocess.run([str(BIN / "grype"), f"sbom:{f}", "-o", "json", "--file", str(out), "-q"],
                           capture_output=True, text=True, env=ENV, timeout=600)
        if not out.exists():
            return {"alerts": [], "n_packages": None, "error": p.stderr[-300:]}
        j = json.loads(out.read_text())
    al = []
    for m in j.get("matches") or []:
        art = m["artifact"]
        ga = _ga_from(None, art.get("purl"))
        if not ga:
            ga = _ga_from(art.get("name"), None) or f"?:{art.get('name')}".lower()
        ids = [m["vulnerability"]["id"]] + [r["id"] for r in m.get("relatedVulnerabilities") or []]
        al.append([ga, canon(ids), art.get("version")])
    return {"alerts": al, "n_packages": None}


def run_trivy(f: Path) -> dict:
    with tempfile.TemporaryDirectory() as t:
        out = Path(t) / "t.json"
        p = subprocess.run([str(BIN / "trivy"), "--cache-dir", str(CACHE / "trivy"), "sbom", "--skip-db-update",
                            "--skip-java-db-update", "--offline-scan", "--list-all-pkgs", "-f", "json", "-o", str(out),
                            "-q", str(f)], capture_output=True, text=True, env=ENV, timeout=600)
        if not out.exists():
            return {"alerts": [], "n_packages": None, "error": p.stderr[-300:]}
        j = json.loads(out.read_text())
    al, npk = [], 0
    for r in j.get("Results") or []:
        npk += len(r.get("Packages") or [])
        for v in r.get("Vulnerabilities") or []:
            ga = _ga_from(v.get("PkgName"), (v.get("PkgIdentifier") or {}).get("PURL"))
            ids = [v.get("VulnerabilityID")] + list(v.get("VendorIDs") or [])
            al.append([ga, canon(ids), v.get("InstalledVersion")])
    return {"alerts": al, "n_packages": npk}


def _cached(f: Path, scanner: str, fn) -> dict:
    """Scanner results depend only on the file content: identical variants (most fix* variants equal pub when the
    release has no gap of that class) are scanned once."""
    h = hashlib.sha1(f.read_bytes()).hexdigest()
    p = SCANS / "_byhash" / f"{h}.{scanner}.json"
    if p.exists():
        return load(p)
    r = fn(f)
    if "error" not in r:
        save(r, p)
    return r


def scan_release(key: str, variants=VARIANTS, force: bool = False, only=SCANNERS) -> int:
    vdir = INV / key / "variants"
    if not vdir.exists():
        return 0
    root = load(INV / key / "inventory.json")["summary"]["root"].rsplit(":", 1)[0].lower()
    files = {v: vdir / f"{v}.cdx.json" for v in variants if (vdir / f"{v}.cdx.json").exists()}
    n = 0
    for s in only:
        todo = {v: f for v, f in files.items() if force or not (SCANS / key / f"{v}.{s}.json").exists()}
        if not todo:
            continue
        if s == "osv":
            uniq = {}
            for v, f in todo.items():
                uniq.setdefault(hashlib.sha1(f.read_bytes()).hexdigest(), f)
            missing = [f for h, f in uniq.items() if not (SCANS / "_byhash" / f"{h}.osv.json").exists()]
            if missing:
                for fp, r in run_osv(missing).items():
                    if "error" not in r and Path(fp).exists():
                        save(r, SCANS / "_byhash" / f"{hashlib.sha1(Path(fp).read_bytes()).hexdigest()}.osv.json")
            fn = lambda f: {"alerts": [], "n_packages": None, "error": "osv run failed"}
        else:
            fn = run_grype if s == "grype" else run_trivy
        for v, f in todo.items():
            r = dict(_cached(f, s, fn))
            r["alerts"] = sorted({tuple(a) for a in r["alerts"] if a[0] and a[0] != root})
            save(r, SCANS / key / f"{v}.{s}.json")
            n += 1
    return n


def run(name: str, jobs: int = 1, variants=VARIANTS, force=False):
    """osv-scanner and Trivy are fast; Grype reads a 3.4 GB database per call, so it runs one call at a time
    unless --jobs says otherwise (parallel calls thrash the page cache on a 7 GB machine)."""
    alias_map()
    keys = samples(name).key.tolist()
    n = sum(scan_release(k, variants, force, ("osv", "trivy")) for k in keys)
    with ThreadPoolExecutor(jobs) as ex:
        n += sum(ex.map(lambda k: scan_release(k, variants, force, ("grype",)), keys))
    print("scanned", n, "variant files")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("set", choices=["pilot", "main", "all", "combo"])
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    run(a.set, a.jobs, tuple(a.variants.split(",")), a.force)
