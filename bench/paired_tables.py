"""Paired comparisons on identical sample subsets (LLM methods ran on stratified subsets) + Wilcoxon tests + figures."""
from __future__ import annotations
import math
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy.stats import wilcoxon
from vera import config
from bench.analysis import short, boot_ci, PAL

R, F = config.RESULTS, config.FIGURES
COLS = ["vuln_p", "vuln_r", "vuln_f1", "vuln_r_sev", "vuln_r_high", "vuln_brier", "exact_f1", "comp_f1",
        "defective_fixed", "hallucination", "seconds", "llm_calls", "llm_prompt_tokens", "llm_completion_tokens"]


def load(exp):
    df = pd.read_csv(R / f"{exp}.csv")
    df = df[df["error"].isna()].copy()
    df["method"] = df["method"].map(short)
    df["degrade"] = df["degrade"].fillna("natural")
    df["key"] = df["eco"] + "/" + df["sample"] + "/" + df["seed"].astype(str) + "/" + df["degrade"]
    return df


def paired(df, methods, anchor, ref, name, title):
    """Restrict every method to the samples on which `anchor` ran; test `ref` vs others (paired Wilcoxon on vuln F1)."""
    keys = set(df[df.method == anchor]["key"])
    sub = df[df.key.isin(keys) & df.method.isin(methods)]
    # keep only keys present for every method
    cnt = sub.groupby("key")["method"].nunique()
    full = set(cnt[cnt == len(methods)].index)
    sub = sub[sub.key.isin(full)]
    rows = []
    piv = sub.pivot_table(index="key", columns="method", values="vuln_f1")
    for m in methods:
        g = sub[sub.method == m]
        r = {"method": m, "n": len(g)}
        for c in COLS:
            if c in g:
                r[c] = g[c].mean()
        lo, hi = boot_ci(g["vuln_f1"])
        r["vuln_f1_ci95"] = f"[{lo:.2f}, {hi:.2f}]"
        if m != ref and ref in piv and m in piv:
            d = piv[ref] - piv[m]
            r["p_wilcoxon_vs_" + ref] = wilcoxon(piv[ref], piv[m]).pvalue if (d != 0).sum() >= 5 else float("nan")
        rows.append(r)
    t = pd.DataFrame(rows)
    t.to_csv(R / f"table_{name}.csv", index=False)
    print(f"\n### {title}  (n = {len(full)} cặp mẫu)")
    show = ["method", "n", "vuln_p", "vuln_r", "vuln_f1", "vuln_f1_ci95", "vuln_r_high", "exact_f1", "comp_f1",
            "hallucination", "seconds", "llm_calls"] + [c for c in t.columns if c.startswith("p_wilcoxon")]
    print(t[[c for c in show if c in t]].round(3).to_string(index=False))
    # per-ecosystem vuln F1
    pe = sub.groupby(["method", "eco"])["vuln_f1"].mean().unstack().reindex(methods).round(3)
    pe.to_csv(R / f"table_{name}_by_eco.csv")
    print(pe.to_string())
    return t, pe


def bar(pe: pd.DataFrame, fname: str, title: str):
    ecos = list(pe.columns)
    methods = list(pe.index)
    fig, ax = plt.subplots(figsize=(1.6 + 1.4 * len(ecos), 3.2))
    w = 0.8 / len(methods)
    for i, m in enumerate(methods):
        ax.bar(np.arange(len(ecos)) + i * w, pe.loc[m].values, w, label=m, color=PAL[i % len(PAL)])
    ax.set_xticks(np.arange(len(ecos)) + 0.4 - w / 2, ecos)
    ax.set_ylim(0, 1.05); ax.set_ylabel("vuln F1"); ax.set_title(title, fontsize=9)
    ax.legend(fontsize=6, ncol=2, loc="upper left", bbox_to_anchor=(1.0, 1.0))
    fig.tight_layout(); fig.savefig(F / fname, bbox_inches="tight"); plt.close(fig)


def cost_quality(tables: list[tuple[str, pd.DataFrame]]):
    """RQ4 scatter: quality vs LLM tokens per SBOM."""
    fig, ax = plt.subplots(figsize=(5.4, 3.6))
    seen = set()
    pts = []
    for lab, t in tables:  # first table = main Qwen subset; later tables only add methods not seen yet
        for _, r in t.iterrows():
            if r["method"] in seen:
                continue
            seen.add(r["method"])
            tok = (r.get("llm_prompt_tokens", 0) or 0) + (r.get("llm_completion_tokens", 0) or 0)
            pts.append((r["method"], max(tok, 50), r["vuln_f1"], lab))
    for i, (m, x, y, lab) in enumerate(pts):
        c = PAL[2] if m.startswith("VERA") else PAL[3] if m[:2] in ("B3", "B4") else PAL[0]
        ax.scatter(x, y, color=c, s=36, zorder=3)
        dy = -9 if "Opus" in m else 3
        ax.annotate(f"{m} ({lab})", (x, y), fontsize=6, xytext=(4, dy), textcoords="offset points")
    ax.set_xscale("log"); ax.set_xlabel("token LLM / SBOM (log; 50 = không dùng LLM)"); ax.set_ylabel("vuln F1")
    ax.set_title("RQ4 – Chất lượng vs chi phí LLM", fontsize=9)
    fig.tight_layout(); fig.savefig(F / "rq4_cost_quality.png"); plt.close(fig)


def v2_tables():
    """VERA v2 against v1 and the baselines, always on identical samples (paired Wilcoxon on vuln F1 vs VERA2)."""
    Q = "@Qwen3.6-35B"
    V1, V2 = "VERA-noLLM", "VERA2-noLLM"
    rows = []

    def one(df, methods, name, title, anchor=V2, ref=V2):
        if df is None or not {anchor, ref} <= set(df.method):
            print(f"(skip {name}: runs missing)")
            return None
        methods = [m for m in methods if m in set(df.method)]
        t, pe = paired(df, methods, anchor, ref, name, title)
        a, b = t[t.method == ref], t[t.method == V1 if ref == V2 else t.method == "VERA" + Q]
        if len(a) and len(b):
            col = "p_wilcoxon_vs_" + ref
            rows.append({"scenario": title, "n": int(a.n.iloc[0]), "v1_vuln_f1": b.vuln_f1.iloc[0], "v2_vuln_f1": a.vuln_f1.iloc[0],
                         "delta": a.vuln_f1.iloc[0] - b.vuln_f1.iloc[0], "v1_exact_f1": b.exact_f1.iloc[0], "v2_exact_f1": a.exact_f1.iloc[0],
                         "v1_comp_f1": b.comp_f1.iloc[0], "v2_comp_f1": a.comp_f1.iloc[0],
                         "v1_vuln_p": b.vuln_p.iloc[0], "v2_vuln_p": a.vuln_p.iloc[0], "v1_vuln_r": b.vuln_r.iloc[0], "v2_vuln_r": a.vuln_r.iloc[0],
                         "p_wilcoxon": b[col].iloc[0] if col in b else float("nan")})
        return t, pe

    def maybe(exp):
        return load(exp) if (R / f"{exp}.csv").exists() else None

    one(maybe("main_natural"), ["B0", "B1-ts", "B2", V1, V2], "paired_v2_natural", "Tự nhiên (test)")
    for lv, vn in (("light", "nhẹ"), ("medium", "trung bình"), ("heavy", "nặng")):
        one(maybe(f"degraded_{lv}"), ["B0", "B1-ts", V1, V2], f"paired_v2_{lv}", f"Suy giảm {vn} (test)")
    ct = maybe("containers")
    if ct is not None:
        for lv, vn in (("medium", "trung bình"), ("heavy", "nặng")):
            one(ct[ct.degrade == lv], ["B0", "B1-ts", V1, V2], f"paired_v2_containers_{lv}", f"Container – suy giảm {vn}")
    ho = maybe("holdout")
    if ho is not None:
        one(ho[ho.degrade == "natural"], ["B0", "B1-ts", "B2", V1, V2, V2 + "-locktime"], "paired_v2_holdout_natural", "Hold-out – tự nhiên")
        for lv, vn in (("medium", "trung bình"), ("heavy", "nặng")):
            one(ho[ho.degrade == lv], ["B0", "B1-ts", V1, V2, V2 + "-noClosure", V2 + "-locktime"], f"paired_v2_holdout_{lv}", f"Hold-out – suy giảm {vn}")
    ab = maybe("ablation_v2")
    if ab is not None:
        for lv in ("natural", "medium", "heavy"):
            sub = ab[ab.degrade == lv]
            ms = [V2] + sorted(m for m in set(sub.method) if m.startswith(V2 + "-"))
            if len(sub) and len(ms) > 1:
                paired(sub, ms, V2, V2, f"paired_v2_ablation_{lv}", f"Ablation v2 – {lv}")
    hv = maybe("degraded_heavy")
    if hv is not None and "VERA2" + Q in set(hv.method):
        r = one(hv, ["B1-ts", "B3" + Q, V1, "VERA" + Q, V2, "VERA2" + Q, "VERA2-proposals" + Q], "paired_v2_heavy_llm",
                "Suy giảm nặng – có LLM (Qwen3.6-35B)", anchor="VERA2" + Q, ref="VERA2" + Q)
        if r:
            bar(r[1], "v2_heavy_llm.png", "SBOM suy giảm nặng: vuln F1 (cặp mẫu, v1 vs v2)")
    nat = maybe("main_natural")
    if nat is not None and "VERA2" + Q in set(nat.method):
        one(nat, ["B2", "B3" + Q, V1, "VERA" + Q, V2, "VERA2" + Q], "paired_v2_natural_llm", "Tự nhiên – có LLM (Qwen3.6-35B)",
            anchor="VERA2" + Q, ref="VERA2" + Q)
    if ct is not None and "VERA2" + Q in set(ct.method):
        one(ct[ct.degrade == "heavy"], ["B1-ts", V1, "VERA" + Q, V2, "VERA2" + Q], "paired_v2_containers_llm",
            "Container nặng – có LLM (Qwen3.6-35B)", anchor="VERA2" + Q, ref="VERA2" + Q)
    if rows:
        s = pd.DataFrame(rows)
        s.to_csv(R / "table_v1_vs_v2.csv", index=False)
        print("\n### v1 vs v2 (cặp mẫu)\n", s.round(3).to_string(index=False))
        sym = s[~s.scenario.str.contains("LLM")]
        fig, ax = plt.subplots(figsize=(1.5 + 0.95 * len(sym), 3.3))
        x = np.arange(len(sym))
        ax.bar(x - 0.2, sym.v1_vuln_f1, 0.4, label="VERA v1 (không LLM)", color=PAL[0])
        ax.bar(x + 0.2, sym.v2_vuln_f1, 0.4, label="VERA v2 (không LLM)", color=PAL[2])
        for i, (_, r_) in enumerate(sym.iterrows()):
            star = "*" if r_.p_wilcoxon == r_.p_wilcoxon and r_.p_wilcoxon < 0.05 else ""
            ax.annotate(f"{r_.delta:+.2f}{star}", (i + 0.2, r_.v2_vuln_f1), ha="center", fontsize=7, xytext=(0, 2), textcoords="offset points")
        ax.set_xticks(x, [f"{t_}\n(n={n})" for t_, n in zip(sym.scenario, sym.n)], fontsize=6)
        ax.set_ylim(0, 1.08); ax.set_ylabel("vuln F1"); ax.legend(fontsize=7, loc="lower left")
        ax.set_title("VERA v1 vs v2 trên cùng mẫu (* p < 0,05, Wilcoxon cặp)", fontsize=9)
        fig.tight_layout(); fig.savefig(F / "v1_vs_v2.png"); plt.close(fig)
    proposal_stats()


def proposal_stats():
    """How good are the LLM version proposals? (runs of VERA2-proposals@<model>)"""
    out = []
    for exp in ("degraded_heavy", "main_natural", "containers"):
        p = R / f"{exp}.csv"
        if not p.exists():
            continue
        df = pd.read_csv(p)
        if "x_proposals_targets" not in df:
            continue
        df = df[df.method.str.startswith("VERA2-proposals@") & df.error.isna()]
        if exp == "containers":
            df = df[df.degrade == "heavy"]
        if df.empty:
            continue
        g = df[["x_proposals_targets", "x_proposals_chunks", "x_proposals_proposed", "x_proposals_verified", "x_proposals_changed"]].sum()
        out.append({"exp": exp, "n_sbom": len(df), "targets": int(g.iloc[0]), "llm_calls": int(g.iloc[1]), "proposed": int(g.iloc[2]),
                    "verified": int(g.iloc[3]), "changed_version": int(g.iloc[4]),
                    "verified_rate": g.iloc[3] / g.iloc[2] if g.iloc[2] else float("nan")})
    if out:
        t = pd.DataFrame(out)
        acc = proposal_accuracy()
        if acc is not None:
            t = t.merge(acc, on="exp", how="left")
        t.to_csv(R / "table_v2_proposals.csv", index=False)
        print("\n### Đề xuất version của LLM (v2)\n", t.round(3).to_string(index=False))


def proposal_accuracy():
    """Check every LLM proposal against the ground truth (from the saved agent traces):
    how many verified proposals are right, and how many of the rejected ones were in fact right."""
    import json
    from collections import defaultdict
    from vera import sbom_io
    from bench.common import sample_dir
    rows = []
    for exp in ("degraded_heavy", "main_natural"):
        c = defaultdict(int)
        reasons = defaultdict(int)
        for f in (R / "runs" / exp).glob("VERA2-proposals@*/*.traces.json"):
            run = json.loads(f.with_name(f.name.replace(".traces.json", ".json")).read_text())
            truth = sbom_io.load(sample_dir(run["eco"], run["sample"]) / "truth.json")
            tv = defaultdict(set)
            for comp in truth.components:
                tv[comp.osv_name().lower()].add(comp.version)
            for tr in json.loads(f.read_text()):
                if tr.get("kind") != "proposal" or not tr.get("proposal"):
                    continue
                for a in tr["proposal"]["accepted"]:
                    ok, was = a["version"] in tv[a["component"].lower()], a["was"] in tv[a["component"].lower()]
                    c["verified"] += 1; c["verified_correct"] += ok
                    if a["applied"] and a["version"] != a["was"]:
                        c["fixed"] += ok and not was; c["broken"] += was and not ok
                for r_ in tr["proposal"]["rejected"]:
                    c["rejected"] += 1; c["rejected_but_correct"] += r_["version"] in tv[r_["component"].lower()]
                    reasons[("outside candidate set" if "outside" in r_["reason"] else "does not exist" if "does not exist" in r_["reason"]
                             else "violates range" if "violates" in r_["reason"] else "published after timestamp" if "published after" in r_["reason"]
                             else "other")] += 1
        if c["verified"] + c["rejected"]:
            rows.append({"exp": exp, "verified_correct": c["verified_correct"],
                         "verified_precision": c["verified_correct"] / max(c["verified"], 1), "wrong_to_right": c["fixed"],
                         "right_to_wrong": c["broken"], "rejected": c["rejected"], "rejected_but_correct": c["rejected_but_correct"],
                         **{f"rej_{k.replace(' ', '_')}": v for k, v in reasons.items()}})
    return pd.DataFrame(rows) if rows else None


def main():
    nat = load("main_natural")
    Q, O = "@Qwen3.6-35B", "@Opus5"
    t1, pe1 = paired(nat, ["B0", "B1-ts", "B2", "B3" + Q, "VERA-noLLM", "VERA" + Q], "B3" + Q, "VERA" + Q,
                     "paired_natural_qwen", "SBOM lỗi tự nhiên — tập con Qwen")
    bar(pe1, "paired_natural_qwen.png", "SBOM lỗi tự nhiên: vuln F1 (cặp mẫu, Qwen3.6-35B)")
    t2, pe2 = paired(nat, ["B2", "B3" + O, "VERA-noLLM", "VERA" + O], "B3" + O, "VERA" + O,
                     "paired_natural_opus", "SBOM lỗi tự nhiên — tập con Opus 5")
    t3, pe3 = paired(nat, ["B2", "B4" + Q, "VERA-noLLM", "VERA" + Q], "B4" + Q, "VERA" + Q,
                     "paired_natural_b4", "SBOM lỗi tự nhiên — so với ReAct agent tổng quát (B4)")
    t3b, _ = paired(nat, ["B4" + O, "VERA" + O, "VERA-noLLM"], "B4" + O, "VERA" + O,
                    "paired_natural_b4_opus", "B4@Opus5 vs VERA@Opus5")
    t4, _ = paired(nat, ["B2", "VERA-noLLM"], "B2", "VERA-noLLM", "paired_natural_symbolic",
                   "SBOM lỗi tự nhiên — toàn bộ tập test (phương pháp không LLM)")
    hv = load("degraded_heavy")
    t5, pe5 = paired(hv, ["B0", "B1-ts", "B3" + Q, "VERA-noLLM", "VERA@Qwen3.5-35B", "VERA@Qwen3.5-122B", "VERA" + Q],
                     "VERA" + Q, "VERA" + Q, "paired_heavy_qwen", "SBOM suy giảm nặng — tập con Qwen (so sánh model)")
    bar(pe5, "paired_heavy.png", "SBOM suy giảm nặng: vuln F1 (cặp mẫu)")
    t6, _ = paired(hv, ["B1-ts", "B3" + O, "VERA-noLLM", "VERA" + O, "VERA" + Q], "VERA" + O, "VERA" + O,
                   "paired_heavy_opus", "SBOM suy giảm nặng — tập con Opus 5")
    md = load("degraded_medium")
    paired(md, ["B0", "B1-ts", "VERA-noLLM", "VERA" + Q], "VERA" + Q, "VERA" + Q, "paired_medium_qwen",
           "SBOM suy giảm trung bình — tập con Qwen")
    lt = load("degraded_light")
    paired(lt, ["B0", "B1-ts", "VERA-noLLM"], "VERA-noLLM", "VERA-noLLM", "paired_light", "SBOM suy giảm nhẹ — toàn bộ test")
    paired(md, ["B0", "B1-ts", "VERA-noLLM"], "VERA-noLLM", "VERA-noLLM", "paired_medium_all", "SBOM suy giảm trung bình — toàn bộ test")
    paired(hv, ["B0", "B1-ts", "VERA-noLLM"], "VERA-noLLM", "VERA-noLLM", "paired_heavy_all", "SBOM suy giảm nặng — toàn bộ test")
    ct = load("containers")
    for lv in ("medium", "heavy"):
        sub = ct[ct.degrade == lv]
        ms = ["B0", "B1-ts", "VERA-noLLM"] + (["VERA" + Q] if lv == "heavy" else [])
        paired(sub, ms, ms[-1], ms[-1], f"paired_containers_{lv}", f"Container — suy giảm {lv}")
    ab = load("ablation_llm")
    paired(ab, ["VERA" + Q, "VERA-noVerifier" + Q, "VERA-noVUG" + Q], "VERA" + Q, "VERA" + Q, "paired_ablation_llm",
           "Ablation phần LLM (suy giảm nặng)")
    cost_quality([("n=36", t1), ("n=18", t2), ("n=18", t3)])


if __name__ == "__main__":
    import sys
    if "v2" not in sys.argv[1:]:
        main()
    if "v1" not in sys.argv[1:]:
        v2_tables()
