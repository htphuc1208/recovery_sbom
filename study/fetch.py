"""Samples and raw data.

    python -m study.fetch sample pilot            # the 32 Maven releases of data/bench/A/maven
    python -m study.fetch sample main --n 360     # stratified random sample of the sbom-mc frame (Gamage et al., MSR'25)
    python -m study.fetch fetch pilot|main [--jobs 2]

For each release: published CycloneDX JSON SBOM, released POM and JAR from Maven Central (raw/<key>/), and the Maven
dependency tree of the released POM resolved in the study-mvn container (work/<key>/tree.json).
"""
from __future__ import annotations
import argparse
import random
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import httpx
import pandas as pd
from study.common import CENTRAL, DATA, RAW, WORK, MVN_CONTAINER, key_of, save, load

_client = httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": "sbom-gap-study/0.1 (research)"})
JARS = DATA.parent.parent / "tools" / "cache" / "jars"


def base_url(g: str, a: str, v: str) -> str:
    return f"{CENTRAL}/{g.replace('.', '/')}/{a}/{v}"


def download(url: str, dest: Path, retries: int = 4) -> bool:
    if dest.exists() and dest.stat().st_size > 0:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    for i in range(retries):
        try:
            with _client.stream("GET", url) as r:
                if r.status_code == 404:
                    return False
                if r.status_code != 200:
                    raise httpx.HTTPError(str(r.status_code))
                tmp = dest.with_name(f"{dest.name}.{threading.get_ident()}.part")
                with open(tmp, "wb") as f:
                    for chunk in r.iter_bytes(1 << 16):
                        f.write(chunk)
                tmp.rename(dest)
                return True
        except httpx.HTTPError:
            time.sleep(2 ** i)
    return False


# ------------------------------------------------------------------ samples
def sample_pilot() -> pd.DataFrame:
    rows = []
    for d in sorted((DATA.parent / "bench" / "A" / "maven").iterdir()):
        m = load(d / "meta.json")
        g, a = m["repo"].split(":")
        rows.append({"key": key_of(g, a, m["version"]), "g": g, "a": a, "v": m["version"], "stratum": "pilot",
                     "sbom_url": f"{base_url(g, a, m['version'])}/{a}-{m['version']}-cyclonedx.json"})
    df = pd.DataFrame(rows)
    df.to_csv(DATA / "samples_pilot.csv", index=False)
    return df


def sample_main(n: int, seed: int = 0, share_mismatch: float = 1 / 3, max_per_project: int = 4) -> pd.DataFrame:
    """One release per artifact (random), JSON SBOMs only, releases with at least one dependency on either side.
    Stratified on sbom-mc's own 'dependencies_match' flag; mismatches are over-sampled (weights saved for estimates)."""
    fr = pd.read_csv(DATA / "raw" / "sbom-mc" / "dependency_counts.csv")
    fr = fr[fr.file_path.str.endswith(".json") & ((fr.sbom_deps > 0) | (fr.graph_deps > 0))].copy()
    fr["ga"] = fr.releaseId.str.rsplit(":", n=1).str[0]
    pilot = set(pd.read_csv(DATA / "samples_pilot.csv").apply(lambda r: f"{r.g}:{r.a}", axis=1))
    fr = fr[~fr.ga.isin(pilot)]
    rng = random.Random(seed)
    per_ga = fr.groupby("ga").apply(lambda x: x.iloc[rng.randrange(len(x))], include_groups=False).reset_index()
    per_ga["stratum"] = per_ga.dependencies_match.map({True: "match", False: "mismatch"})
    # a few projects (OpenDaylight, GlassFish, Flink…) publish hundreds of modules: cap the number of artifacts per
    # project (first three groupId labels) so the sample is not one project's build configuration repeated
    per_ga["project"] = per_ga.ga.str.split(":").str[0].str.split(".").str[:3].str.join(".")
    per_ga = per_ga.sample(frac=1, random_state=seed).groupby(["stratum", "project"]).head(max_per_project)
    sizes = per_ga.stratum.value_counts().to_dict()
    want = {"mismatch": round(n * share_mismatch), "match": n - round(n * share_mismatch)}
    parts = []
    for s, k in want.items():
        pool = per_ga[per_ga.stratum == s]
        parts.append(pool.sample(n=min(k, len(pool)), random_state=seed))
    df = pd.concat(parts)
    rows = []
    for _, r in df.iterrows():
        g, a, v = r.releaseId.split(":")
        rows.append({"key": key_of(g, a, v), "g": g, "a": a, "v": v, "stratum": r.stratum,
                     "frame_size": sizes[r.stratum], "project": r.project, "sbom_url": f"{CENTRAL}/{r.file_path[len('sbom/'):]}",
                     "mc_sbom_deps": r.sbom_deps, "mc_graph_deps": r.graph_deps})
    out = pd.DataFrame(rows).sample(frac=1, random_state=seed)
    out.to_csv(DATA / "samples_main.csv", index=False)
    print(f"frame (one release per artifact): {sizes}; sampled {out.stratum.value_counts().to_dict()}")
    return out


def samples(name: str) -> pd.DataFrame:
    if name == "all":
        return pd.concat([samples("pilot"), samples("main")])
    return pd.read_csv(DATA / f"samples_{name}.csv")


# ------------------------------------------------------------------ fetch
def fetch_raw(r) -> dict:
    d = RAW / r.key
    st = {"key": r.key}
    st["sbom"] = download(r.sbom_url, d / "sbom.cdx.json")
    b = base_url(r.g, r.a, r.v)
    st["pom"] = download(f"{b}/{r.a}-{r.v}.pom", d / "pom.xml")
    st["jar"] = download(f"{b}/{r.a}-{r.v}.jar", d / "artifact.jar")
    return st


def maven_tree(key: str, timeout: int = 600) -> dict:
    w = WORK / key
    out = w / "tree.json"
    if out.exists():
        return {"key": key, "tree": True, "tree_s": 0.0}
    w.mkdir(parents=True, exist_ok=True)
    (w / "pom.xml").write_bytes((RAW / key / "pom.xml").read_bytes())
    t0 = time.time()
    cmd = ["docker", "exec", "-w", f"/study/work/{key}", "-e", "MAVEN_OPTS=-Xmx600m", MVN_CONTAINER, "mvn", "-B", "-ntp",
           "-Duser.home=/var/maven", "-Daether.syncContext.named.factory=file-lock", "-Daether.syncContext.named.nameMapper=file-gav",
           "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree", "-DoutputType=json", "-DoutputFile=tree.json"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        (w / "mvn.log").write_text(p.stdout[-20000:] + p.stderr[-5000:])
    except subprocess.TimeoutExpired:
        (w / "mvn.log").write_text("TIMEOUT")
    return {"key": key, "tree": out.exists(), "tree_s": round(time.time() - t0, 1)}


def mvn_error(key: str) -> str:
    log = WORK / key / "mvn.log"
    if not log.exists():
        return ""
    errs = [l for l in log.read_text().splitlines() if l.startswith("[ERROR]") and len(l) > 10]
    return errs[0][8:300] if errs else ""


def fetch(name: str, jobs: int = 2) -> pd.DataFrame:
    df = samples(name)
    with ThreadPoolExecutor(8) as ex:
        raw = list(ex.map(fetch_raw, [r for r in df.itertuples()]))
    st = pd.DataFrame(raw)
    ok = st[st.sbom & st.pom].key.tolist()
    with ThreadPoolExecutor(jobs) as ex:
        trees = list(ex.map(maven_tree, ok))
    st = st.merge(pd.DataFrame(trees), on="key", how="left")
    st["tree"] = st["tree"].fillna(False).astype(bool)
    st["mvn_error"] = [mvn_error(k) if not t else "" for k, t in zip(st.key, st.tree)]
    st.to_csv(DATA / f"fetch_{name}.csv", index=False)
    print(st[["sbom", "pom", "jar", "tree"]].sum().to_dict(), "of", len(st))
    return st


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sample", "fetch"])
    ap.add_argument("set", choices=["pilot", "main"])
    ap.add_argument("--n", type=int, default=360)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()
    if a.cmd == "sample":
        (sample_pilot() if a.set == "pilot" else sample_main(a.n, a.seed))
    else:
        fetch(a.set, a.jobs)
