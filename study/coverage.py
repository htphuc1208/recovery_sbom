"""Coverage report v0 (RQ4): which items of a published SBOM a scanner can actually check, and why not.

    python -m study.coverage [pilot|main|all]   -> data/study/coverage/<key>.json, results/study/<set>_rq4_*.csv

Rules only (no inference). Three levels of evidence available to the receiver:
  file      the SBOM alone
  +pom      + the released POM from the registry (direct dependencies declared there but absent from the SBOM)
  +jar      + the released JAR (components shaded into it, META-INF/maven/**/pom.properties, absent from the SBOM)
Item status: checked | partial (a scanner may skip it: no purl, version only in purl or only in the version field,
non-canonical purl) | unchecked (no usable version, a range, no identifier) | out-of-scope (non-maven purl type).
Evaluation against the lost alerts measured in study.analyze; baselines: sbomqs comprehensive score, sbomqs NTIA
(2026) profile score, the package counts reported by osv-scanner and Trivy.
"""
from __future__ import annotations
import argparse
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
import numpy as np
import pandas as pd
from scipy.stats import mannwhitneyu, spearmanr
from study.common import RAW, INV, SCANS, RESULTS, DATA, TOOLS, save, load, is_placeholder, is_range
from study.inventory import parse_sbom, reachable, sbom_scopes, eff_version
from study.scan import SCANNERS
from study.fetch import samples
from study import bytecode

COV = DATA / "coverage"


def item_status(c: dict) -> tuple[str, str]:
    if c["purl_type"] and c["purl_type"] != "maven":
        return "out-of-scope", f"purl-type:{c['purl_type']}"
    if not c["g"] and c["purl_type"] != "maven":
        return "unchecked", "no-identifier"
    vp, vf = c["v_purl"], c["v_field"]
    if is_placeholder(vp) and is_placeholder(vf):
        return "unchecked", "no-version"
    if is_range(eff_version(c)):
        return "unchecked", "version-range"
    if c["purl_type"] != "maven":
        return "partial", "no-purl"
    if is_placeholder(vp):
        return "partial", "version-field-only"
    if is_placeholder(vf):
        return "partial", "version-purl-only"
    if not c["purl_canonical"]:
        return "partial", "purl-form"
    return "checked", ""


def pom_direct(pom: Path, scopes) -> tuple[set[str], int]:
    """groupId:artifactId of the direct dependencies declared in the released POM (no resolution), unresolved count."""
    try:
        root = ET.parse(pom).getroot()
    except ET.ParseError:
        return set(), 0
    ns = root.tag[1:].split("}")[0] if root.tag.startswith("{") else ""
    t = (lambda x: f"{{{ns}}}{x}") if ns else (lambda x: x)
    props = {}
    pr = root.find(t("properties"))
    if pr is not None:
        for e in pr:
            props[e.tag.split("}")[-1]] = (e.text or "").strip()
    g = (root.findtext(t("groupId")) or root.findtext(f"{t('parent')}/{t('groupId')}") or "").strip()
    props.update({"project.groupId": g, "pom.groupId": g, "groupId": g,
                  "project.parent.groupId": (root.findtext(f"{t('parent')}/{t('groupId')}") or "").strip()})
    out, unresolved = set(), 0
    deps = root.find(t("dependencies"))
    for d in (deps.findall(t("dependency")) if deps is not None else []):
        sc = (d.findtext(t("scope")) or "compile").strip()
        if sc not in scopes:
            continue
        gid = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), (d.findtext(t("groupId")) or "").strip())
        aid = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), (d.findtext(t("artifactId")) or "").strip())
        if "${" in gid + aid or not gid or not aid:
            unresolved += 1
            continue
        out.add(f"{gid}:{aid}".lower())
    return out, unresolved


def sbomqs(path: Path) -> tuple[float | None, float | None]:
    p = subprocess.run([str(TOOLS / "bin" / "sbomqs"), "score", "--json", "--profile", "ntia", str(path)],
                       capture_output=True, text=True, timeout=120)
    q = subprocess.run([str(TOOLS / "bin" / "sbomqs"), "score", "--json", str(path)], capture_output=True, text=True,
                       timeout=120)
    try:
        ntia = json.loads(p.stdout)["files"][0]["profiles"][0]["score"]
    except Exception:
        ntia = None
    try:
        comp = json.loads(q.stdout)["files"][0]["sbom_quality_score"]
    except Exception:
        comp = None
    return comp, ntia


def report(key: str) -> dict | None:
    sp = RAW / key / "sbom.cdx.json"
    ip = INV / key / "inventory.json"
    if not sp.exists() or not ip.exists():
        return None
    sb = parse_sbom(sp)
    rootk = f"{sb['root']['g']}:{sb['root']['a']}".lower()
    inv = load(ip)
    if not sb["root"]["a"]:
        rootk = inv["summary"]["root"].rsplit(":", 1)[0].lower()
    comps = [c for c in sb["components"] if f"{c['g']}:{c['a']}".lower() != rootk]
    items = []
    for c in comps:
        st, why = item_status(c)
        items.append({"ga": f"{c['g']}:{c['a']}".lower(), "version": eff_version(c), "status": st, "reason": why})
    present = {i["ga"] for i in items} | {c["a"].lower() for c in comps}
    from collections import Counter
    indeg = Counter(x for v in sb["deps"].values() for x in v)
    orphan = sum(1 for c in comps if indeg.get(c["bom_ref"], 0) == 0) / len(comps) if comps else 0.0
    doc = {"no_graph": not sb["deps"], "orphan_ratio": round(orphan, 3), "graph_degenerate": (not sb["deps"]) or orphan > 0.5,
           "compositions": sb["has_compositions"], "declares_scopes": "maven.scopes" in sb["props"] or "+" in sb["tool"],
           "aggregate": sb["props"].get("maven.goal") == "makeAggregateBom", "tool": sb["tool"]}
    direct, unresolved = pom_direct(RAW / key / "pom.xml", sbom_scopes(sb))
    pom_missing = sorted(g for g in direct if g not in present and g.split(":")[1] not in present and g != rootk)
    shaded_missing = []
    if (RAW / key / "artifact.jar").exists():
        info = bytecode.jar_info(RAW / key / "artifact.jar")
        for g, a, v in info["shaded"]:
            k = f"{g}:{a}".lower()
            if k != rootk and k not in present and v and not is_placeholder(v):
                shaded_missing.append(f"{k}@{v}")
    comp_q, ntia_q = sbomqs(sp)
    rep = {"key": key, "items": items, "document": doc,
           "pom_check": {"direct_declared": len(direct), "missing_from_sbom": pom_missing, "unresolved": unresolved},
           "jar_check": {"shaded_missing_from_sbom": shaded_missing},
           "counts": {s: sum(1 for i in items if i["status"] == s) for s in ("checked", "partial", "unchecked", "out-of-scope")},
           "sbomqs": comp_q, "sbomqs_ntia": ntia_q}
    save(rep, COV / f"{key}.json")
    return rep


def markdown(rep: dict) -> str:
    """Human-readable coverage report (the format a receiver would read)."""
    c = rep["counts"]
    n = sum(c.values())
    lines = [f"### Báo cáo phạm vi kiểm tra — `{rep['key'].replace('__', ':')}`", "",
             f"- Mục trong SBOM: {n} · đã đối chiếu {c['checked']} · một phần {c['partial']} · chưa đối chiếu được "
             f"{c['unchecked']} · ngoài phạm vi {c['out-of-scope']}"]
    for i in rep["items"]:
        if i["status"] != "checked":
            lines.append(f"  - `{i['ga']}@{i['version']}`: **{i['status']}** ({i['reason']})")
    d = rep["document"]
    if d["graph_degenerate"]:
        lines.append(f"- Đồ thị phụ thuộc không đủ (orphan ratio {d['orphan_ratio']}): không dùng đường dẫn để loại cảnh báo.")
    if rep["pom_check"]["missing_from_sbom"]:
        lines.append("- Khai báo trong POM nhưng vắng trong SBOM: " + ", ".join(f"`{x}`" for x in rep["pom_check"]["missing_from_sbom"]))
    if rep["jar_check"]["shaded_missing_from_sbom"]:
        lines.append("- Được gộp (shaded) trong JAR nhưng vắng trong SBOM: " + ", ".join(f"`{x}`" for x in rep["jar_check"]["shaded_missing_from_sbom"]))
    if not d["declares_scopes"]:
        lines.append("- SBOM không khai báo phạm vi (scope) đã bao phủ.")
    return "\n".join(lines)


def auroc(scores, y) -> float:
    s, y = np.asarray(scores, float), np.asarray(y, bool)
    if y.sum() == 0 or (~y).sum() == 0:
        return float("nan")
    u = mannwhitneyu(s[y], s[~y], alternative="two-sided").statistic
    return float(u / (y.sum() * (~y).sum()))


def evaluate(name: str):
    rel = pd.read_csv(RESULTS / f"{name}_releases.csv")
    diffs = pd.read_csv(RESULTS / f"{name}_alert_diffs.csv")
    lost = diffs[diffs.mechanism != "spurious"]
    rows = []
    for key in rel.key.unique():
        p = COV / f"{key}.json"
        if not p.exists():
            continue
        rep = load(p)
        c = rep["counts"]
        n = max(sum(c.values()), 1)
        r = rel[rel.key == key]
        row = {"key": key, "project": r.project.iloc[0], "n_items": sum(c.values()),
               "lost_any": int(r.lost.sum() > 0), "lost_total": int(r.lost.sum()), "true_total": int(r.true.sum()),
               "lost_shipped_any": int(r.lost_shipped.sum() > 0),
               "unverified_share": (c["partial"] + c["unchecked"] + c["out-of-scope"]) / n,
               "pom_missing": len(rep["pom_check"]["missing_from_sbom"]),
               "shaded_missing": len(rep["jar_check"]["shaded_missing_from_sbom"]),
               "sbomqs": rep["sbomqs"], "sbomqs_ntia": rep["sbomqs_ntia"],
               "graph_degenerate": rep["document"]["graph_degenerate"]}
        for s in SCANNERS:
            row[f"lost_{s}"] = int(r[r.scanner == s].lost.sum())
        for s in ("osv", "trivy"):
            pp = SCANS / key / f"pub.{s}.json"
            npk = load(pp).get("n_packages") if pp.exists() else None
            row[f"shortfall_{s}"] = (sum(c.values()) - npk) if npk is not None else np.nan
        rows.append(row)
    ev = pd.DataFrame(rows)
    ev["score_file"] = ev.unverified_share
    ev["score_pom"] = ev.unverified_share + (ev.pom_missing > 0)
    ev["score_jar"] = ev.score_pom + (ev.shaded_missing > 0)
    ev["score_sbomqs"] = -ev.sbomqs.fillna(ev.sbomqs.median())
    ev["score_ntia"] = -ev.sbomqs_ntia.fillna(ev.sbomqs_ntia.median())
    ev["score_shortfall"] = ev[["shortfall_osv", "shortfall_trivy"]].max(axis=1).fillna(0)
    out = []
    for sc in ("score_file", "score_pom", "score_jar", "score_sbomqs", "score_ntia", "score_shortfall"):
        rho = spearmanr(ev[sc], ev.lost_total / ev.true_total.clip(lower=1)).statistic if ev[sc].nunique() > 1 else np.nan
        flag = ev[sc] > (0 if sc in ("score_file", "score_pom", "score_jar", "score_shortfall") else ev[sc].median())
        tp = int((flag & (ev.lost_any == 1)).sum())
        tps = int((flag & (ev.lost_shipped_any == 1)).sum())
        out.append({"signal": sc, "auroc_lost_any": round(auroc(ev[sc], ev.lost_any), 3),
                    "auroc_lost_shipped": round(auroc(ev[sc], ev.lost_shipped_any), 3),
                    "recall_shipped": round(tps / max(ev.lost_shipped_any.sum(), 1), 3),
                    "spearman_lost_share": round(float(rho), 3) if rho == rho else np.nan,
                    "flagged": int(flag.sum()), "flagged_with_loss": tp,
                    "precision": round(tp / max(flag.sum(), 1), 3),
                    "recall": round(tp / max(ev.lost_any.sum(), 1), 3)})
    # item level: S_pub items that carry a lost alert, by status
    items = []
    lost_ga = lost.groupby("key").ga.apply(set).to_dict()
    for key in ev.key:
        rep = load(COV / f"{key}.json")
        for i in rep["items"]:
            items.append({"key": key, "status": i["status"], "reason": i["reason"],
                          "carries_lost_alert": i["ga"] in lost_ga.get(key, set())})
    it = pd.DataFrame(items)
    # lost alerts on components absent from the SBOM: caught by the POM / JAR checks?
    d1 = lost[lost.families.str.contains("D1", na=False)]
    caught = []
    for _, r in d1.iterrows():
        rep = load(COV / f"{r.key}.json")
        caught.append({"key": r.key, "scanner": r.scanner, "ga": r.ga,
                       "caught_by_pom": r.ga in rep["pom_check"]["missing_from_sbom"],
                       "caught_by_jar": any(x.startswith(r.ga + "@") for x in rep["jar_check"]["shaded_missing_from_sbom"])})
    return ev, pd.DataFrame(out), it, pd.DataFrame(caught)


def main(name: str):
    from concurrent.futures import ThreadPoolExecutor
    COV.mkdir(parents=True, exist_ok=True)
    keys = samples(name).key.tolist()
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(report, keys))
    ev, sig, it, caught = evaluate(name)
    ev.to_csv(RESULTS / f"{name}_rq4_releases.csv", index=False)
    sig.to_csv(RESULTS / f"{name}_rq4_signals.csv", index=False)
    t_it = it.groupby(["status", "reason"]).agg(items=("key", "size"), with_lost=("carries_lost_alert", "sum")).reset_index() \
        if len(it) else pd.DataFrame()
    t_it.to_csv(RESULTS / f"{name}_rq4_items.csv", index=False)
    caught.to_csv(RESULTS / f"{name}_rq4_d1_caught.csv", index=False)
    print(sig.to_string(index=False)); print(t_it.to_string(index=False))
    if len(caught):
        print(caught[["caught_by_pom", "caught_by_jar"]].mean(), len(caught))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("set", nargs="?", default="main", choices=["pilot", "main", "all"])
    main(ap.parse_args().set)
