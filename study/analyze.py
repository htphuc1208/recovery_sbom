"""RQ1–RQ3 tables from inventory/ and scans/.

    python -m study.analyze [pilot|main|all]     -> results/study/*.csv

Alert = (groupId:artifactId, canonical vulnerability id). For scanner s and release r:
  T = alerts of s on the reference variant, found = T ∩ alerts on pub, lost = T − pub, spurious = pub − T.
A component may carry several labels (no groupId + placeholder version -> D2 and D3). Each lost alert gets two
results from the repair variants (fixD1, fixD2, fixD3, fixD23 = identifier and version together, fixall):
  attribution  which gap families had to be repaired: 'D1', 'D2', 'D3' (that family alone suffices and is the only
               one that does), 'D2|D3' (either alone suffices), 'D2&D3' (only both together), 'none'; plus the Shapley
               share of each family (shares of a recovered alert sum to 1, so per-family totals add up to the
               recovered alerts without double counting a component with two labels)
               A component that still has no version in a variant (D3-missing / D3-range not repaired) does not count
               as recovered there: a scanner reporting it matched the name only (name_only_match marks such alerts).
  mechanism    M-ignored  the information is in the file in another place or form (D2-purlform, D3-purlonly,
                          D3-fieldonly) and 'canon' (same information, canonical form) brings the alert back
               M-wrong    the families needed carry wrong data (D3-wrong, D2-group)
               M-absent   the families needed carry missing data (D1, no groupId / purl, missing version, ...)
               joint repairs combine with '+' (M-absent+M-wrong), alternative repairs with '|'
               M-other    not recovered by repairing this component's labels
Main-sample estimates are weighted by stratum (frame size / analysed releases) and get 95% bootstrap intervals
resampling projects (clusters).
"""
from __future__ import annotations
import argparse
import json
from collections import Counter, defaultdict
import numpy as np
import pandas as pd
from study.common import INV, SCANS, RESULTS, DATA, load
from study.scan import SCANNERS, VARIANTS
from study.fetch import samples

FAMILY = lambda f: f.split("-")[0]           # D1, D2, D3, D4
SHIPPED = ("compile", "runtime", "shaded")


def release_alerts(key: str):
    A = {}
    for s in SCANNERS:
        for v in VARIANTS:
            p = SCANS / key / f"{v}.{s}.json"
            if not p.exists():
                return None
            A[(s, v)] = {(a[0], a[1]) for a in load(p)["alerts"]}
    return A


FIX_OF = {frozenset(): "pub", frozenset({"D1"}): "fixD1", frozenset({"D2"}): "fixD2", frozenset({"D3"}): "fixD3",
          frozenset({"D2", "D3"}): "fixD23", frozenset({"D1", "D2", "D3"}): "fixall"}
WRONG = {"D3-wrong", "D2-group"}
PRESENT = {"D2-purlform", "D3-purlonly", "D3-fieldonly"}      # the information is in the file, in another place / form
NOVERSION = {"D3-missing", "D3-range"}                         # no concrete version anywhere in the file
FAMILIES = ("D1", "D2", "D3")


def attribute(al, s, A, flags) -> dict:
    """Factorial attribution of one lost alert over the gap families its component carries (D4 does not change what a
    scanner reports and is left out). v(S) = 1 if the alert is found once families S are repaired."""
    from itertools import combinations
    from math import factorial
    P = sorted({FAMILY(f) for f in flags} & set(FAMILIES))

    noversion = bool(NOVERSION & set(flags))

    def v(S):
        # an alert reported on a component that still has no version is a match on the name only (some scanners
        # report every advisory whose range covers any version): not evidence that the repair brought it back
        S = frozenset(S)
        if not S or (noversion and "D3" not in S):
            return 0
        return int(al in A[(s, FIX_OF.get(S, "fixall"))])
    n = len(P)
    shares = {f: 0.0 for f in FAMILIES}
    for i in P:
        rest = [x for x in P if x != i]
        for k in range(len(rest) + 1):
            for S in combinations(rest, k):
                shares[i] += factorial(k) * factorial(n - k - 1) / factorial(n) * (v(set(S) | {i}) - v(S))
    alone = [f for f in P if v({f})]
    if len(alone) == 1:
        att = alone[0]
    elif len(alone) > 1:
        att = "|".join(alone)
    elif P and v(P):
        att = "&".join(P)
    else:
        att = "none"
    if al in A[(s, "canon")] and PRESENT & set(flags):
        mech = "M-ignored"
    elif att == "none":
        mech = "M-other"
    else:
        joiner = "|" if "|" in att else "+"
        kinds = []
        for fam in att.replace("&", "|").split("|"):
            k = "M-wrong" if any(FAMILY(f) == fam and f in WRONG for f in flags) else "M-absent"
            if k not in kinds:
                kinds.append(k)
        mech = joiner.join(sorted(kinds))
    name_only = noversion and any(al in A[(s, x)] for x in ("canon", "fixD2"))
    return {"attribution": att, "mechanism": mech, "name_only_match": name_only,
            **{f"share_{f}": round(shares[f], 4) for f in FAMILIES}}


def collect(name: str):
    smp = samples(name).set_index("key")
    rel_rows, lost_rows, comp_rows = [], [], []
    for key in smp.index:
        ip = INV / key / "inventory.json"
        if not ip.exists():
            continue
        inv = load(ip)
        A = release_alerts(key)
        if A is None:
            continue
        S = inv["summary"]
        lab = {l["ga"]: l for l in inv["labels"]}
        extra = {e["ga"]: e for e in inv["extras"]}
        meta = smp.loc[key]
        base = {"key": key, "stratum": meta.stratum, "project": meta.get("project") if "project" in meta else key.split("__")[0],
                "tool": S["tool"], "goal": S["goal"], "env_profiles": S.get("env_profiles") or "",
                "n_pub": S["n_pub"], "n_ref": S["n_ref"], "n_extra": S["n_extra"], "has_graph": S["has_graph"]}
        for l in inv["labels"]:
            comp_rows.append({**base, **{k: l[k] for k in ("ga", "scope", "depth", "source", "confidence")},
                              "flags": "|".join(l["flags"]) or "OK"})
        for s in SCANNERS:
            T, P = A[(s, "ref")], A[(s, "pub")]
            lost, spur = T - P, P - T
            row = {**base, "scanner": s, "true": len(T), "found": len(T & P), "lost": len(lost), "spurious": len(spur),
                   "canon_found": len(T & A[(s, "canon")]), "fixall_found": len(T & A[(s, "fixall")])}
            nover = {l["ga"] for l in inv["labels"] if NOVERSION & set(l["flags"])}
            row["found_name_only"] = sum(1 for a in T & P if a[0] in nover)
            for v in ("fixD1", "fixD2", "fixD3", "fixD23"):
                row[f"{v}_recovered"] = len(lost & A[(s, v)])
            # shipped = what reaches a consumer's runtime: compile / runtime / shaded (not provided / system)
            Ts = {a for a in T if a[0] in lab and lab[a[0]]["scope"] in SHIPPED}
            row.update({"true_shipped": len(Ts), "found_shipped": len(Ts & P), "lost_shipped": len(Ts - P)})
            rel_rows.append(row)
            for al in lost:
                l = lab.get(al[0])
                flags = l["flags"] if l else ["?"]
                lost_rows.append({**base, "scanner": s, "ga": al[0], "vuln": al[1], "flags": "|".join(flags) or "OK",
                                  "families": "|".join(sorted({FAMILY(f) for f in flags})) or "OK",
                                  "scope": l["scope"] if l else None, "confidence": l["confidence"] if l else None,
                                  **attribute(al, s, A, flags)})
            for al in spur:
                l, e = lab.get(al[0]), extra.get(al[0])
                why = (e["kind"] if e else ("D3-wrong" if l and "D3-wrong" in l["flags"] else
                                            ("same-component" if l else "?")))
                lost_rows.append({**base, "scanner": s, "ga": al[0], "vuln": al[1], "flags": why, "families": "SPURIOUS",
                                  "scope": l["scope"] if l else None, "confidence": l["confidence"] if l else None,
                                  "mechanism": "spurious", "attribution": None})
    return pd.DataFrame(rel_rows), pd.DataFrame(lost_rows), pd.DataFrame(comp_rows)


def weights(rel: pd.DataFrame, name: str) -> pd.Series:
    if name == "pilot":
        return pd.Series(1.0, index=rel.index)
    smp = samples("main").set_index("key")
    fs = smp.frame_size.to_dict()
    analysed = rel.drop_duplicates("key").groupby("stratum").size().to_dict()
    return rel.apply(lambda r: fs.get(r.key, 1) / analysed[r.stratum] if r.stratum in analysed else 1.0, axis=1)


def boot(df: pd.DataFrame, stat, B: int = 1000, seed: int = 0):
    """95% interval of stat(df) resampling projects with replacement (weights kept)."""
    rng = np.random.default_rng(seed)
    groups = {p: g for p, g in df.groupby("project")}
    names = list(groups)
    vals = []
    for _ in range(B):
        pick = rng.choice(len(names), len(names), replace=True)
        vals.append(stat(pd.concat([groups[names[i]] for i in pick])))
    vals = np.array([v for v in vals if v == v])
    return (float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))) if len(vals) else (np.nan, np.nan)


def fmt(x, ci=None, pct=True):
    f = (lambda v: f"{100 * v:.1f}%") if pct else (lambda v: f"{v:.3f}")
    return f(x) + (f" [{f(ci[0])}, {f(ci[1])}]" if ci else "")


def rq1(rel, lost, comp, name):
    out = []
    rel = rel.copy()
    rel["w"] = weights(rel, name)
    for s in SCANNERS:
        r = rel[rel.scanner == s]
        rec = lambda d: (d.found * d.w).sum() / max((d.true * d.w).sum(), 1e-9)
        anyl = lambda d: ((d.lost > 0) * d.w).sum() / d.w.sum()
        spur = lambda d: (d.spurious * d.w).sum() / max((d.true * d.w).sum(), 1e-9)
        has = r[r.true > 0]
        recs = lambda d: (d.found_shipped * d.w).sum() / max((d.true_shipped * d.w).sum(), 1e-9)
        anys = lambda d: ((d.lost_shipped > 0) * d.w).sum() / d.w.sum()
        out.append({"scanner": s, "releases": len(r), "with_true_alerts": len(has), "true_alerts": int(r.true.sum()),
                    "lost_alerts": int(r.lost.sum()), "spurious_alerts": int(r.spurious.sum()),
                    "alert_recall_pub": fmt(rec(r), boot(r, rec)),
                    "releases_with_loss": fmt(anyl(r), boot(r, anyl)),
                    "spurious_per_true": fmt(spur(r), boot(r, spur)),
                    "true_shipped": int(r.true_shipped.sum()), "lost_shipped": int(r.lost_shipped.sum()),
                    "alert_recall_shipped": fmt(recs(r), boot(r, recs)),
                    "releases_with_loss_shipped": fmt(anys(r), boot(r, anys)),
                    "recall_canon": fmt((r.canon_found * r.w).sum() / max((r.true * r.w).sum(), 1e-9)),
                    "recall_fixall": fmt((r.fixall_found * r.w).sum() / max((r.true * r.w).sum(), 1e-9))})
    t1 = pd.DataFrame(out)
    # gap prevalence over reference components
    comp = comp.copy()
    fam = comp["flags"].str.split("|").apply(lambda fs: sorted({FAMILY(f) for f in fs}))
    rows = []
    for c in ["OK", "D1", "D2", "D3", "D4"]:
        m = fam.apply(lambda fs: c in fs)
        rows.append({"label": c, "components": int(m.sum()), "share": fmt(m.mean()),
                     "releases_with": int(comp[m].key.nunique())})
    for f, n in Counter(x for fs in comp["flags"].str.split("|") for x in fs if x != "OK").most_common():
        rows.append({"label": f, "components": n, "share": fmt(n / len(comp)),
                     "releases_with": int(comp[comp["flags"].str.contains(f, regex=False)].key.nunique())})
    t2 = pd.DataFrame(rows)
    # lost alerts by gap family x scanner (+ recovery by single fixes)
    L = lost[lost.mechanism != "spurious"]
    # lost alerts by the families their component carries (a component with two labels counts once, under 'D2|D3'
    # style keys), by the repair that brings them back, and per family as Shapley shares (no double counting)
    if len(L):
        t3 = L.groupby(["families", "attribution", "scanner"]).size().unstack(fill_value=0)
        sh = L.groupby("scanner")[[f"share_{f}" for f in FAMILIES]].sum().round(1)
        sh["recovered"] = L[L.attribution != "none"].groupby("scanner").size()
        sh["lost"] = L.groupby("scanner").size()
    else:
        t3, sh = pd.DataFrame(), pd.DataFrame()
    rec = rel.groupby("scanner")[["lost", "fixD1_recovered", "fixD2_recovered", "fixD3_recovered", "fixD23_recovered"]].sum()
    return t1, t2, t3, rec, sh


def rq2(lost):
    L = lost[lost.mechanism != "spurious"]
    if not len(L):
        return pd.DataFrame(), pd.DataFrame()
    t = L.groupby(["scanner", "mechanism"]).size().unstack(fill_value=0)
    t["total"] = t.sum(axis=1)
    by_flag = L.groupby(["mechanism", "attribution", "flags", "scanner"]).size().unstack(fill_value=0)
    return t, by_flag


def rq3(name):
    """Closed-world path filter on the published graph: alerts found on pub whose component is not reachable from
    the root would be suppressed; the No-Edges rule (orphan ratio > 0.5 -> unknown) is applied for comparison."""
    from study.inventory import parse_sbom, reachable
    from study.common import RAW
    rows = []
    for key in samples(name).key:
        ip = INV / key / "inventory.json"
        A = release_alerts(key) if ip.exists() else None
        if A is None:
            continue
        sb = parse_sbom(RAW / key / "sbom.cdx.json")
        rootk = f"{sb['root']['g']}:{sb['root']['a']}".lower()
        comps = [c for c in sb["components"] if f"{c['g']}:{c['a']}".lower() != rootk]
        indeg = Counter(x for v in sb["deps"].values() for x in v)
        orphans = sum(1 for c in comps if indeg.get(c["bom_ref"], 0) == 0)
        ratio = orphans / len(comps) if comps else 0.0
        reach = reachable(sb)
        unreach = {f"{c['g']}:{c['a']}".lower() for c in comps if c["bom_ref"] not in reach}
        for s in SCANNERS:
            T, P = A[(s, "ref")], A[(s, "pub")]
            found = T & P
            supp = {a for a in found if a[0] in unreach}
            rows.append({"key": key, "scanner": s, "has_graph": bool(sb["deps"]), "orphan_ratio": round(ratio, 3),
                         "found": len(found), "suppressed_closed_world": len(supp),
                         "suppressed_no_edges_rule": 0 if ratio > 0.5 else len(supp)})
    return pd.DataFrame(rows)


def main(name):
    RESULTS.mkdir(parents=True, exist_ok=True)
    rel, lost, comp = collect(name)
    rel.to_csv(RESULTS / f"{name}_releases.csv", index=False)
    lost.to_csv(RESULTS / f"{name}_alert_diffs.csv", index=False)
    comp.to_csv(RESULTS / f"{name}_components.csv", index=False)
    t1, t2, t3, rec, sh = rq1(rel, lost, comp, name)
    t1.to_csv(RESULTS / f"{name}_rq1_recall.csv", index=False)
    t2.to_csv(RESULTS / f"{name}_rq1_gaps.csv", index=False)
    t3.to_csv(RESULTS / f"{name}_rq1_lost_by_gap.csv")
    rec.to_csv(RESULTS / f"{name}_rq1_recovery.csv")
    sh.to_csv(RESULTS / f"{name}_rq1_shapley.csv")
    m, bf = rq2(lost)
    m.to_csv(RESULTS / f"{name}_rq2_mechanism.csv")
    bf.to_csv(RESULTS / f"{name}_rq2_mechanism_by_flag.csv")
    r3 = rq3(name)
    r3.to_csv(RESULTS / f"{name}_rq3_edges.csv", index=False)
    pd.set_option("display.width", 250)
    print(t1.to_string(index=False)); print(t2.to_string(index=False)); print(t3); print(rec); print(sh); print(m); print(bf)
    if len(r3):
        print(r3.groupby("scanner")[["found", "suppressed_closed_world", "suppressed_no_edges_rule"]].sum())
        print("releases without graph:", (~r3.drop_duplicates("key").has_graph).sum(),
              "orphan>0.5:", (r3.drop_duplicates("key").orphan_ratio > 0.5).sum())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("set", nargs="?", default="main", choices=["pilot", "main", "all"])
    main(ap.parse_args().set)
