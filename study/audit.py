"""Manual audit of the automatic gap labels.

    python -m study.audit sample [--n 50]   -> data/study/audit_sample.csv (+ evidence in data/study/audit_evidence.md)
    python -m study.audit summary           -> results/study/audit_summary.csv  (after filling verdict / note)

A stratified random sample of differences between S_pub and R_ref (labelled reference components and extra
components), with the evidence an auditor needs: the SBOM entry, the path in the resolved Maven tree, whether the
released POM itself names the artifact, and profile activations. Verdicts:
  gap        a real gap in the published SBOM for the stated scope
  env        the difference comes from the build environment (profiles, properties), not from the SBOM
  scope      the difference is a scope convention (provided / optional / test), not a gap
  pipeline   the label is wrong (bug or limitation of this study's pipeline)
"""
from __future__ import annotations
import argparse
import random
import pandas as pd
from study.common import RAW, WORK, INV, DATA, RESULTS, load


def tree_path(tree: dict, ga: str) -> str:
    def walk(n, path):
        for ch in n.get("children") or []:
            k = f"{ch['groupId']}:{ch['artifactId']}".lower()
            p = path + [f"{ch['groupId']}:{ch['artifactId']}:{ch['version']} ({ch.get('scope')})"]
            if k == ga:
                return p
            r = walk(ch, p)
            if r:
                return r
        return None
    return " -> ".join(walk(tree, []) or ["(not in tree)"])


def sample(n: int, seed: int = 0, rnd: int = 1):
    from study.fetch import samples
    rows = []
    for key in samples("all").key:
        p = INV / key / "inventory.json"
        if not p.exists():
            continue
        inv = load(p)
        for l in inv["labels"]:
            if l["flags"] and l["flags"] != ["D4-unreach"]:
                rows.append({"key": key, "kind": "label", "label": "|".join(l["flags"]), "ga": l["ga"],
                             "v_ref": l["v_ref"], "scope": l["scope"], "pub": f"{l['pub_purl']} / {l['pub_v_field']}"})
        for e in inv["extras"]:
            rows.append({"key": key, "kind": "extra", "label": e["kind"], "ga": e["ga"], "v_ref": None, "scope": None,
                         "pub": f"{e['purl']} / {e['v']}"})
    df = pd.DataFrame(rows)
    prev = None
    if rnd > 1 and (DATA / "audit_sample.csv").exists():
        prev = pd.read_csv(DATA / "audit_sample.csv")
        seen = set(zip(prev.key, prev.ga))
        df = df[[(k, g) not in seen for k, g in zip(df.key, df.ga)]].reset_index(drop=True)
    rng = random.Random(seed)
    df["cls"] = df.label.str.split("|").str[0]
    per = max(1, n // df.cls.nunique())
    pick = pd.concat([g.sample(n=min(per, len(g)), random_state=seed) for _, g in df.groupby("cls")])
    if len(pick) < n:
        rest = df.drop(pick.index)
        pick = pd.concat([pick, rest.sample(n=min(n - len(pick), len(rest)), random_state=seed)])
    pick = pick.reset_index(drop=True)
    ev = []
    for i, r in pick.iterrows():
        tree = load(WORK / r.key / "tree.json")
        pom = (RAW / r.key / "pom.xml").read_text(errors="replace")
        a = r.ga.split(":")[1]
        inv = load(INV / r.key / "inventory.json")["summary"]
        ev.append(f"#### {i}. {r.key} — {r.label} — `{r.ga}`\n- ref: {r.v_ref} ({r.scope}); pub: {r.pub}\n"
                  f"- tree: {tree_path(tree, r.ga)}\n- released POM names artifactId: {a in pom}; "
                  f"env profiles: {inv.get('env_profiles') or '-'}; tool: {inv['tool']}; goal: {inv['goal']}\n")
    pick["verdict"] = ""
    pick["note"] = ""
    pick["round"] = rnd
    if prev is not None:
        pick = pd.concat([prev, pick], ignore_index=True)
    pick.to_csv(DATA / "audit_sample.csv", index=False)
    (DATA / f"audit_evidence_round{rnd}.md").write_text("\n".join(ev))
    print(pick.cls.value_counts())


def summary():
    df = pd.read_csv(DATA / "audit_sample.csv")
    t = df.groupby(["round", "cls", "verdict"]).size().unstack(fill_value=0)
    t.to_csv(RESULTS / "audit_summary.csv")
    print(t)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sample", "summary"])
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    sample(a.n, a.seed, a.round) if a.cmd == "sample" else summary()
