"""Does VERA's offline OSV matcher (vera.vuln) agree with a reference scanner?

Every vulnerability number in the report comes from vera.vuln (local OSV snapshot). Here the ground-truth SBOMs of a
test subset are scanned with osv-scanner (official Docker image, online OSV API) and the two sets of findings are
compared at the granularity the benchmark is scored on: (component, vulnerability) pairs, a component being an
ecosystem + package name (an SBOM that contains two versions of a package counts a vulnerability once).

    python -m bench.osv_agreement [--per-eco 10]
      -> results/osv_agreement.csv          per SBOM
         results/table_osv_agreement.csv    per ecosystem (+ ALL)
         results/osv_agreement_diff.csv     every finding reported by only one of the two, with the reason when known

Disagreements are split into (a) advisories that do not exist in VERA's snapshot of data/osv/SNAPSHOT_DATE (the
reference queries today's OSV database) and (b) everything else = genuine matcher differences. Nothing is filtered
out of the headline numbers; the snapshot-adjusted figures are reported next to them.
"""
from __future__ import annotations
import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
import pandas as pd
from vera import config, sbom_io, vuln
from vera.model import Component
from bench.run_experiments import samples

IMAGE = "ghcr.io/google/osv-scanner:latest"
TYPE = {"npm": "npm", "PyPI": "pypi", "Maven": "maven"}


def _key(eco: str, name: str) -> str | None:
    t = TYPE.get(eco)
    if not t:
        return None
    if t == "maven" and ":" in name:
        g, a = name.split(":", 1)
        purl = f"pkg:maven/{g}/{a}"
    elif t == "npm" and name.startswith("@") and "/" in name:
        s, n = name.split("/", 1)
        purl = f"pkg:npm/%40{s[1:]}/{n}"
    else:
        purl = f"pkg:{t}/{name}"
    return Component(name=name, purl=purl).key()


def reference_findings(sboms: dict[str, Path]) -> tuple[dict[str, set], str]:
    """sboms: {label: CycloneDX file} -> ({label: {(component key, canonical vuln id): {versions}}}, scanner version)"""
    with tempfile.TemporaryDirectory() as tmp:
        tin, tout = Path(tmp) / "in", Path(tmp) / "out"
        tin.mkdir(); tout.mkdir(); tout.chmod(0o777)
        for label, p in sboms.items():
            shutil.copy(p, tin / f"{label}.cdx.json")      # the scanner recognises SBOMs by file name
        ver = subprocess.run(["docker", "run", "--rm", IMAGE, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
        r = subprocess.run(["docker", "run", "--rm", "-v", f"{tin}:/data:ro", "-v", f"{tout}:/out", IMAGE, "scan", "source", "-r", "/data",
                            "--format", "json", "--output-file", "/out/r.json", "--verbosity", "error"], capture_output=True, text=True)
        if not (tout / "r.json").exists():       # exit code 1 only means "vulnerabilities found"
            raise RuntimeError(f"osv-scanner failed: {r.stderr[-500:]}")
        j = json.loads((tout / "r.json").read_text())
    out: dict[str, dict] = {label: {} for label in sboms}
    for res in j.get("results", []):
        label = Path(res["source"]["path"]).name[:-len(".cdx.json")]
        for pk in res.get("packages", []):
            p = pk["package"]
            k = _key(p.get("ecosystem", ""), p.get("name", ""))
            if not k:
                continue
            for g in pk.get("groups", []):
                ids = sorted(set(g.get("ids", [])) | set(g.get("aliases", [])))
                out[label].setdefault((k, vuln.canonical_id({"id": ids[0], "aliases": ids[1:]})), set()).add(p.get("version"))
    return out, ver


def vera_findings(path: Path) -> dict:
    return {(f.component, f.vuln): {f.version} for f in vuln.scan(sbom_io.load(path), probabilistic=False)}


_SNAP: dict[str, bool] = {}


def in_snapshot(vuln_id: str) -> bool:
    """Is this advisory (by any of its ids) part of VERA's OSV snapshot at all?"""
    if vuln_id not in _SNAP:
        with vuln._lock:
            _SNAP[vuln_id] = vuln._db().execute("SELECT 1 FROM adv WHERE id=? OR instr(json, ?) LIMIT 1",
                                                (vuln_id, f'"{vuln_id}"')).fetchone() is not None
    return _SNAP[vuln_id]


def main(per_eco: int = 10):
    todo, by = {}, {}
    for e, d in samples(("npm", "pypi", "maven"), "test"):
        if by.setdefault(e, 0) < per_eco:
            by[e] += 1
            todo[f"{e}__{d.name}"] = d / "truth.json"
    ref, ver = reference_findings(todo)
    rows, diff = [], []
    for label, path in todo.items():
        eco = label.split("__", 1)[0]
        V, O = vera_findings(path), ref[label]
        vs, os_ = set(V), set(O)
        newer = {k for k in os_ - vs if not in_snapshot(k[1])}       # advisory published after VERA's snapshot
        rows.append({"eco": eco, "sample": label.split("__", 1)[1], "vera": len(vs), "reference": len(os_), "both": len(vs & os_),
                     "reference_only_after_snapshot": len(newer)})
        name = label.split("__", 1)[1]
        diff += [{"eco": eco, "sample": name, "only_in": "vera", "component": k, "versions": " ".join(sorted(map(str, V[(k, c)]))),
                  "vuln": c, "reason": ""} for k, c in sorted(vs - os_)]
        diff += [{"eco": eco, "sample": name, "only_in": "reference", "component": k, "versions": " ".join(sorted(map(str, O[(k, c)]))),
                  "vuln": c, "reason": "advisory newer than VERA's OSV snapshot" if (k, c) in newer else ""} for k, c in sorted(os_ - vs)]
    df = pd.DataFrame(rows)
    df.to_csv(config.RESULTS / "osv_agreement.csv", index=False)
    pd.DataFrame(diff, columns=["eco", "sample", "only_in", "component", "versions", "vuln", "reason"]).to_csv(
        config.RESULTS / "osv_agreement_diff.csv", index=False)
    cols = ["vera", "reference", "both", "reference_only_after_snapshot"]
    g = pd.concat([df.groupby("eco")[cols].sum(), df[cols].sum().to_frame("ALL").T])
    g.insert(0, "n_sbom", [int((df.eco == e).sum()) if e != "ALL" else len(df) for e in g.index])
    g["precision_vs_reference"] = (g["both"] / g["vera"]).round(4)      # VERA findings the reference also reports
    g["recall_vs_reference"] = (g["both"] / g["reference"]).round(4)    # reference findings VERA also reports
    g["jaccard"] = (g["both"] / (g["vera"] + g["reference"] - g["both"])).round(4)
    same_db = g["reference"] - g["reference_only_after_snapshot"]        # reference restricted to advisories VERA could know
    g["recall_same_snapshot"] = (g["both"] / same_db).round(4)
    g["jaccard_same_snapshot"] = (g["both"] / (g["vera"] + same_db - g["both"])).round(4)
    snap = (config.OSV_DIR / "SNAPSHOT_DATE").read_text().strip() if (config.OSV_DIR / "SNAPSHOT_DATE").exists() else "?"
    g["reference_scanner"] = ver
    g["vera_osv_snapshot"] = snap
    g.index.name = "eco"
    g.reset_index().to_csv(config.RESULTS / "table_osv_agreement.csv", index=False)
    with pd.option_context("display.width", 220):
        print(g.to_string())
        d = pd.DataFrame(diff)
        if len(d):
            print("\ndisagreements by side:\n", d.groupby(["eco", "only_in", "reason"]).size().to_string())
            rest = d[d.reason == ""]
            print("\nremaining (matcher) disagreements:\n",
                  rest.groupby(["only_in", "component", "versions", "vuln"]).size().sort_values(ascending=False).head(40).to_string())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-eco", type=int, default=10)
    main(ap.parse_args().per_eco)
