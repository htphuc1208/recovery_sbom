"""Parameter tuning on the DEV split only (symbolic VERA, no LLM). The test split is never read here.

  python -m bench.tune v1                 # (mu_days, floor_weight) per ecosystem  -> results/tuning_dev.csv
  python -m bench.tune v2 <stage> [...]   # v2 components, one stage at a time     -> results/tuning_dev_v2.csv
  python -m bench.tune closure-check      # closure rule on UNDEGRADED dev truth: anything it adds is a false positive

v2 stages (coordinate-wise; each stage starts from the choices frozen in vera.pipeline.ECO_DEFAULTS_V2):
  base      v1 and v1 + root-release-date timestamp
  locktime  lock_model x lock_weight (x eps for the 'shared' model)
  siblings  kappa
  dedupe    npm dedupe on/off
  closure   closure_markers x closure_optional
  alpha     weight of a verified LLM proposal (calls the LLM gateway; heavy + medium degradation)
"""
from __future__ import annotations
import itertools
import sys
from concurrent.futures import ProcessPoolExecutor
import pandas as pd
from vera import sbom_io, vuln, config
from vera.pipeline import repair, VeraConfig
from bench.run_experiments import samples
from bench.metrics import evaluate
from bench.degrade import degrade

LEVELS = ("natural", "light", "medium", "heavy")
KEEP = ("exact_f1", "comp_f1", "vuln_f1", "vuln_p", "vuln_r", "vuln_brier", "vuln_fp", "vuln_fn", "n_pred_comps",
        "n_vuln_truth", "n_vuln_pred")
_CASES = None


def tune_v1():
    S = [(e, d, sbom_io.load(d / "truth.json"), sbom_io.load(d / "bad_manifest.json")) for e, d in samples(("pypi", "npm", "maven"), "dev")]
    TF = {d: {(f.component, f.vuln): f.severity for f in vuln.scan(t, False)} for e, d, t, b in S}
    rows = []
    for mu, fw in itertools.product((30, 60, 120, 240), (0.0, 0.25, 0.5, 0.75, 1.0)):
        for e, d, t, b in S:
            r = repair(b, VeraConfig.v1(use_llm=False, mu_days=mu, floor_weight=fw, fill_licenses=False))
            m = evaluate(r.sbom, t, b, truth_findings=TF[d])
            rows.append({"mu": mu, "fw": fw, "eco": e, **{k: m[k] for k in ("exact_f1", "vuln_f1", "vuln_p", "vuln_r", "vuln_brier")}})
    df = pd.DataFrame(rows)
    g = df.groupby(["eco", "mu", "fw"])[["exact_f1", "vuln_f1", "vuln_brier"]].mean()
    g.to_csv(config.RESULTS / "tuning_dev.csv")
    for e in df.eco.unique():
        print(e, "\n", g.loc[e].sort_values(["vuln_f1", "exact_f1"], ascending=False).head(3).round(3).to_string())


# ------------------------------------------------------------------ v2
def cases():
    """[(eco, sample, level, truth, bad, truth_findings)] for every dev sample x degradation level (seed 0)."""
    global _CASES
    if _CASES is None:
        _CASES = []
        for e, d in samples(("npm", "pypi", "maven"), "dev"):
            truth = sbom_io.load(d / "truth.json")
            tf = {(f.component, f.vuln): f.severity for f in vuln.scan(truth, probabilistic=False)}
            for lv in LEVELS:
                if lv == "natural":
                    bad = sbom_io.load(d / "bad_manifest.json")
                else:
                    bad, _ = degrade(truth, lv, 0)
                    bad.metadata["timestamp"] = truth.metadata.get("timestamp")
                _CASES.append((e, d.name, lv, truth, bad, tf))
    return _CASES


def _one(job):
    i, label, kw, v2 = job
    e, name, lv, truth, bad, tf = cases()[i]
    base = dict(use_llm=False, fill_licenses=False)
    cfg = VeraConfig(**{**base, **kw}) if v2 else VeraConfig.v1(**{**base, **kw})
    r = repair(bad, cfg)
    m = evaluate(r.sbom, truth, bad, truth_findings=tf)
    return {"config": label, "eco": e, "sample": name, "level": lv, **{k: m[k] for k in KEEP},
            "closure_added": r.stats.get("closure_added", 0), "seconds": r.stats.get("seconds", 0)}


def run(configs: dict[str, tuple[dict, bool]], levels=LEVELS, workers: int = 6) -> pd.DataFrame:
    """configs: {label: (VeraConfig kwargs, is_v2)}"""
    idx = [i for i, c in enumerate(cases()) if c[2] in levels]
    jobs = [(i, label, kw, v2) for label, (kw, v2) in configs.items() for i in idx]
    with ProcessPoolExecutor(workers) as ex:
        rows = list(ex.map(_one, jobs, chunksize=2))
    df = pd.DataFrame(rows)
    path = config.RESULTS / "tuning_dev_v2.csv"
    if path.exists():
        old = pd.read_csv(path)
        df_all = pd.concat([old, df]).drop_duplicates(subset=["config", "eco", "sample", "level"], keep="last")
    else:
        df_all = df
    df_all.to_csv(path, index=False)
    return df


def micro(df: pd.DataFrame):
    """vuln F1 pooled over all findings of a group: far less sensitive than the per-SBOM mean to one package with
    many advisories flipping in a small SBOM (the dev split has 7-16 SBOMs per ecosystem)."""
    def f(g):
        tp = (g.n_vuln_pred - g.vuln_fp).sum()
        p = tp / max(g.n_vuln_pred.sum(), 1); r = tp / max(g.n_vuln_truth.sum(), 1)
        return 2 * p * r / (p + r) if p + r else 0.0
    t = pd.DataFrame({(e, lv): g.groupby("config", sort=False).apply(f, include_groups=False) for (e, lv), g in df.groupby(["eco", "level"])})
    for e in df.eco.unique():
        t[(e, "pooled")] = df[df.eco == e].groupby("config", sort=False).apply(f, include_groups=False)
    t[("ALL", "pooled")] = df.groupby("config", sort=False).apply(f, include_groups=False)
    with pd.option_context("display.width", 250, "display.max_columns", 40):
        print("--- micro vuln F1 (dev, pooled findings) ---")
        print(t.sort_index(axis=1).round(3).to_string())


def show(df: pd.DataFrame, metric="vuln_f1"):
    t = df.pivot_table(index="config", columns=["eco", "level"], values=metric, sort=False).round(3)
    t[("ALL", "mean")] = df.groupby("config", sort=False)[metric].mean().round(3)
    for e in df.eco.unique():
        t[(e, "mean")] = df[df.eco == e].groupby("config", sort=False)[metric].mean().round(3)
    with pd.option_context("display.width", 250, "display.max_columns", 40):
        print(f"--- {metric} (dev) ---")
        print(t.sort_index(axis=1).to_string())


OFF = dict(use_locktime=False, use_siblings=False, use_dedupe=False, use_closure=False)   # v2 parts not yet staged
KAPPA = None      # set after the siblings stage (None -> vera.pipeline default)


def stage_configs(stage: str) -> dict:
    if stage == "base":
        return {"v1": ({}, False), "v1+rootTs": (dict(use_root_timestamp=True), False)}
    if stage == "locktime":
        c = {"v2-anchor(noLocktime)": ({**OFF, "use_anchor": True}, True)}
        for lw in (0.5, 1.0):
            c[f"population lw={lw}"] = ({**OFF, "use_locktime": True, "lock_model": "population", "lock_weight": lw}, True)
        for eps, lw in itertools.product((0.2, 0.6), (0.5, 1.0)):
            c[f"shared eps={eps} lw={lw}"] = ({**OFF, "use_locktime": True, "lock_model": "shared", "eps": eps, "lock_weight": lw}, True)
        return c
    if stage == "siblings":
        return {f"kappa={k}": ({**OFF, "use_siblings": k > 0, "kappa": float(k)}, True) for k in (0, 3, 30, 300, 3000)}
    if stage == "dedupe":
        return {f"dedupe={d}": ({**OFF, "use_siblings": True, "use_dedupe": d}, True) for d in (False, True)}
    if stage == "closure":
        c = {"closure=off": ({"use_closure": False}, True)}
        for mk, opt in itertools.product(("none", "linux", "universal"), (True, False)):
            c[f"closure markers={mk} optional={opt}"] = ({"use_closure": True, "closure_markers": mk, "closure_optional": opt}, True)
        return c
    if stage == "alpha":   # LLM proposals only (no agent tasks: budget 0); alpha only changes the post-processing
        c = {"proposals=off": ({}, True)}
        for a in (0.3, 0.5, 0.7, 0.9):
            c[f"alpha={a}"] = (dict(use_llm=True, budget=0, alpha=a), True)
        return c
    raise SystemExit(f"unknown stage {stage}")


def closure_check():
    """The closure rule applied to complete ground-truth SBOMs must add (almost) nothing."""
    from vera.graph_completion import closure
    from vera.pipeline import _comp_identity
    rows = []
    for e, d in samples(("npm", "pypi", "maven"), "dev"):
        truth = sbom_io.load(d / "truth.json")
        nodes = [(i[0], i[2], i[1], c.version) for c in truth.components if (i := _comp_identity(c)) and c.version]
        for mk, opt in itertools.product(("none", "linux", "universal"), (True, False)):
            if e != "pypi" and mk != "universal" or e != "npm" and not opt:
                continue
            rec = closure(nodes, truth.metadata.get("timestamp"), markers=mk, optional=opt, max_rounds=1)
            rows.append({"eco": e, "sample": d.name, "markers": mk, "optional": opt, "n_truth": len(nodes), "added_round1": len(rec),
                         "examples": ", ".join(f"{r['name']}<-{r['via']}" for r in rec[:4])})
    df = pd.DataFrame(rows)
    df.to_csv(config.RESULTS / "tuning_dev_v2_closure_check.csv", index=False)
    g = df.groupby(["eco", "markers", "optional"]).agg(n_truth=("n_truth", "sum"), added=("added_round1", "sum"))
    g["fp_rate"] = (g["added"] / g["n_truth"]).round(4)
    print(g.to_string())
    with pd.option_context("display.width", 250, "display.max_colwidth", 120):
        print(df[df.added_round1 > 0][["eco", "sample", "markers", "optional", "n_truth", "added_round1", "examples"]].to_string())


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "v1"
    if mode == "v1":
        tune_v1()
    elif mode == "closure-check":
        closure_check()
    else:
        for st in sys.argv[2:]:
            lv = ("natural",) if st == "dedupe" else ("light", "medium", "heavy") if st == "closure" else \
                ("medium", "heavy") if st == "alpha" else LEVELS
            df = run(stage_configs(st), lv, workers=4 if st == "alpha" else 6)
            for m in ("vuln_f1", "exact_f1"):
                show(df, m)
            micro(df)
