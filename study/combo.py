"""Controlled check of the multi-label attribution: inject identifier and version faults, alone and together, into
real published SBOMs and run the unchanged pipeline (labels -> repair variants -> 3 scanners -> attribution).

    python -m study.combo make [--n 12]   -> data/study/samples_combo.csv, raw/<key>__combo/, data/study/combo_faults.json
    python -m study.inventory combo && python -m study.scan combo && python -m study.combo report

Faults, each on different components that carry alerts the scanners find in the published SBOM:
  D2       groupId and purl removed (name + version kept)
  D3       version replaced by UNKNOWN, purl without version (groupId kept): the version exists nowhere
  D23      groupId and purl removed and version UNKNOWN: {"name": "library-a", "version": "UNKNOWN"}
  D3purl   'version' field removed, the purl keeps the version: the information is in the file
  D3field  version removed from the purl, the 'version' field keeps it: the information is in the file
The last two separate a missing version (M-absent, needs recovery) from one the scanner does not read (M-ignored,
needs normalisation or a scanner fix): same missing field, different mechanism.
bom-refs of faulty components are replaced by opaque ids (cyclonedx-maven-plugin uses the purl as bom-ref, which
would leak the identifier).
"""
from __future__ import annotations
import argparse
import json
import os
import pandas as pd
from study.common import RAW, WORK, DATA, RESULTS, INV, load, save, parse_purl
from study.fetch import samples

FAULTS = ("D2", "D3", "D23", "D3purl", "D3field")


def _walk(comps):
    for c in comps or []:
        yield c
        yield from _walk(c.get("components"))


def degrade(raw: dict, fault_of: dict[str, str]) -> dict:
    j = json.loads(json.dumps(raw))
    rename = {}
    for i, c in enumerate(_walk(j.get("components"))):
        pp = parse_purl(c.get("purl"))
        ga = f"{pp['namespace']}:{pp['name']}".lower() if pp else None
        f = fault_of.get(ga)
        if not f:
            continue
        if f in ("D2", "D23"):
            c.pop("group", None)
            c.pop("purl", None)
            c.pop("cpe", None)
        if f in ("D3", "D23", "D3field") and "purl" in c:
            c["purl"] = c["purl"].split("@")[0] + ("?" + c["purl"].split("?", 1)[1] if "?" in c["purl"] else "")
        if f in ("D3", "D23"):
            c["version"] = "UNKNOWN"
        if f == "D3purl":
            c.pop("version", None)
        if c.get("bom-ref"):
            rename[c["bom-ref"]] = f"combo-{i}"
            c["bom-ref"] = f"combo-{i}"
    for d in j.get("dependencies") or []:
        d["ref"] = rename.get(d.get("ref"), d.get("ref"))
        d["dependsOn"] = [rename.get(x, x) for x in d.get("dependsOn") or []]
    return j


def make(n: int, seed: int = 0):
    rel = pd.read_csv(RESULTS / "main_releases.csv")
    rows, faults = [], {}
    cands = []
    for key in rel[(rel.scanner == "osv") & (rel.found >= 6) & (rel.lost == 0)].key.unique():
        inv = load(INV / key / "inventory.json")
        ok = {l["ga"] for l in inv["labels"] if not l["flags"] and l["scope"] in ("compile", "runtime")}
        alerting = set()
        for s in ("osv", "grype", "trivy"):
            ref, pub = ({(a[0], a[1]) for a in load(DATA / "scans" / key / f"{v}.{s}.json")["alerts"]} for v in ("ref", "pub"))
            alerting |= {a[0] for a in ref & pub}
        comps = sorted(alerting & ok)
        if len(comps) >= len(FAULTS):
            cands.append((key, comps))
    df = pd.DataFrame(cands, columns=["key", "comps"])
    df["project"] = df.key.str.split("__").str[0].str.split(".").str[:3].str.join(".")
    pick = df.sample(frac=1, random_state=seed).groupby("project").head(1).head(n)
    for _, r in pick.iterrows():
        nk = f"{r.key}__combo"
        fault_of = {ga: FAULTS[i % len(FAULTS)] for i, ga in enumerate(r.comps)}
        d = RAW / nk
        d.mkdir(parents=True, exist_ok=True)
        (d / "sbom.cdx.json").write_text(json.dumps(degrade(load(RAW / r.key / "sbom.cdx.json"), fault_of)))
        for f in ("pom.xml", "artifact.jar"):
            if (RAW / r.key / f).exists() and not (d / f).exists():
                os.symlink((RAW / r.key / f).resolve(), d / f)
        (WORK / nk).mkdir(parents=True, exist_ok=True)
        if not (WORK / nk / "tree.json").exists():
            os.symlink((WORK / r.key / "tree.json").resolve(), WORK / nk / "tree.json")
        g, a, v = r.key.split("__")
        rows.append({"key": nk, "g": g, "a": a, "v": v, "stratum": "combo", "frame_size": 1, "project": r.project})
        faults[nk] = fault_of
    pd.DataFrame(rows).to_csv(DATA / "samples_combo.csv", index=False)
    save(faults, DATA / "combo_faults.json")
    print(len(rows), "releases;", sum(len(f) for f in faults.values()), "faulty components")


def report():
    from study.analyze import collect
    faults = load(DATA / "combo_faults.json")
    rel, diffs, comp = collect("combo")
    lost = diffs[diffs.mechanism != "spurious"].copy()
    # every alert the reference has on a faulty component: lost (with attribution) or still found
    rows = []
    for key in rel.key.unique():
        inv = load(INV / key / "inventory.json")
        lab = {l["ga"]: l for l in inv["labels"]}
        for s in ("osv", "grype", "trivy"):
            ref = {(a[0], a[1]) for a in load(DATA / "scans" / key / f"ref.{s}.json")["alerts"]}
            L = lost[(lost.key == key) & (lost.scanner == s)].set_index(["ga", "vuln"])
            for ga, vuln in ref:
                f = faults[key].get(ga)
                if not f:
                    continue
                r = {"key": key, "scanner": s, "fault": f, "ga": ga, "vuln": vuln,
                     "labels": "|".join(lab[ga]["flags"]) if ga in lab else "?"}
                if (ga, vuln) in L.index:
                    x = L.loc[(ga, vuln)]
                    r.update({"outcome": "lost", "attribution": x.attribution, "mechanism": x.mechanism,
                              "name_only_after_repair": bool(x.name_only_match),
                              "share_D2": x.share_D2, "share_D3": x.share_D3})
                else:
                    noversion = ga in lab and ({"D3-missing", "D3-range"} & set(lab[ga]["flags"]))
                    r.update({"outcome": "found, name only" if noversion else "still found", "attribution": "-",
                              "mechanism": "-", "name_only_after_repair": False, "share_D2": 0, "share_D3": 0})
                rows.append(r)
    df = pd.DataFrame(rows)
    df.to_csv(RESULTS / "combo_alerts.csv", index=False)
    t = df.groupby(["fault", "labels", "outcome", "attribution", "mechanism", "name_only_after_repair",
                    "scanner"]).size().unstack("scanner", fill_value=0)
    t.to_csv(RESULTS / "combo_summary.csv")
    sh = df[df.outcome == "lost"].groupby(["fault", "scanner"])[["share_D2", "share_D3"]].sum().unstack("scanner")
    sh.to_csv(RESULTS / "combo_shapley.csv")
    pd.set_option("display.width", 220)
    print(t); print(sh)
    print("releases", rel.key.nunique(), "faulty components", sum(len(f) for f in faults.values()))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["make", "report"])
    ap.add_argument("--n", type=int, default=12)
    a = ap.parse_args()
    make(a.n) if a.cmd == "make" else report()
