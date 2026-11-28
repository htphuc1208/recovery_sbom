"""Tables for the results report that combine the automatic results with the manual audit.

    python -m study.summarize main   -> results/study/main_sum_*.csv (+ printed)

The automatic pipeline labels every difference between the published SBOM and the consumer-view reference; the
manual audit (study.audit) showed that a difference is not always a defect of the SBOM: some come from the build
environment (JDK-activated profiles, a classifier build whose released POM differs from the build classpath,
dependencyManagement used at build time). CAUSES records, for every release that loses alerts, the cause found by
reading its evidence (tree path, released POM, parent POM profiles); the tables then split lost alerts by cause.
"""
from __future__ import annotations
import sys
import pandas as pd
from study.common import RESULTS
from study.analyze import weights, boot, fmt

# release -> (cause, evidence). gap = the SBOM omits / misstates what its own build shipped; env = the SBOM matches
# one build environment while the released POM resolves to another one; unexplained = not resolved by hand.
CAUSES = {
    "org.apache.orc__orc-core__1.7.10": ("env", "POM cha orc có profile java17 (<jdk>[17,)</jdk>) đổi hadoop 2.x→3.3.4; SBOM ghi hadoop 2.2.0 (build JDK < 17)"),
    "org.apache.orc__orc-shims__1.7.10": ("env", "như orc-core: SBOM ghi hadoop 2.7.3, người dùng JDK 17 nhận hadoop 3.3.4"),
    "org.apache.orc__orc-examples__1.7.8": ("env", "như orc-core: SBOM ghi hadoop 2.2.0, người dùng JDK 17 nhận hadoop 3.3.4"),
    "org.apache.hbase__hbase-metrics-api__2.5.6-hadoop3": ("env", "bản -hadoop3: POM phát hành (flattened) giải ra phiên bản cũ hơn classpath lúc build"),
    "org.apache.hbase__hbase-rsgroup__2.5.10-hadoop3": ("env", "như hbase-metrics-api"),
    "de.bund.bva.isyfact__isy-web__6.0.2": ("env", "phiên bản ghim bằng dependencyManagement lúc build, POM phát hành không có; người dùng nhận commons-beanutils 1.7.0 qua tomahawk20"),
    "org.apache.parquet__parquet-avro__1.14.0": ("unexplained", "avro 1.11.3 kéo jackson 2.14.2; SBOM ghi 2.17.0; chưa tìm ra cơ chế ghim lúc build"),
    "org.apache.groovy__groovy-all__5.0.0-alpha-9": ("gap", "SBOM Gradle bỏ các module và phụ thuộc bắc cầu mà POM phát hành kéo theo (jackson-databind)"),
    "org.apache.avro__avro-tools__1.11.2": ("gap", "jline gộp (shaded) vào JAR, SBOM không liệt kê"),
    "org.eclipse.angus__jakarta.mail__2.0.3": ("gap", "org.eclipse.angus:smtp gộp vào JAR, SBOM không liệt kê"),
    "io.telicent.smart-caches.graph__scg-server__0.80.0": ("gap", "guava gộp vào JAR, SBOM không liệt kê"),
    # pilot
    "org.apache.parquet__parquet-hadoop__1.15.1": ("scope", "jackson provided: phiên bản do dependencyManagement lúc build"),
    "org.apache.parquet__parquet-hadoop__1.18.2": ("scope", "như parquet-hadoop 1.15.1"),
}


def generation(tool: str) -> str:
    import re
    if "gradle" in str(tool).lower():
        return "gradle"
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", str(tool))
    if not m:
        return "khác"
    v = tuple(int(x) for x in m.groups())
    if v < (2, 7, 4):
        return "plugin < 2.7.4"
    return "plugin ≥ 2.7.4"


def main(name: str):
    rel = pd.read_csv(RESULTS / f"{name}_releases.csv")
    diffs = pd.read_csv(RESULTS / f"{name}_alert_diffs.csv")
    lost = diffs[diffs.mechanism != "spurious"].copy()
    spur = diffs[diffs.mechanism == "spurious"].copy()
    lost["cause"] = lost.key.map(lambda k: CAUSES.get(k, ("unaudited", ""))[0])
    lost["shipped"] = lost.scope.isin(["compile", "runtime", "shaded"])

    # A. lost alerts by cause (identical across scanners -> show per scanner, plus releases)
    a = lost.groupby(["cause", "scanner"]).agg(lost=("vuln", "size"), shipped=("shipped", "sum"),
                                               releases=("key", "nunique")).unstack("scanner")
    a.to_csv(RESULTS / f"{name}_sum_lost_by_cause.csv")
    print("== A. lost alerts by cause\n", a)
    per_rel = lost[lost.scanner == "osv"].groupby(["key", "cause"]).agg(
        lost=("vuln", "size"), shipped=("shipped", "sum"), flags=("flags", lambda s: ",".join(sorted(set(s)))),
        scope=("scope", lambda s: ",".join(sorted(set(s))))).reset_index()
    per_rel["evidence"] = per_rel.key.map(lambda k: CAUSES.get(k, ("", ""))[1])
    per_rel.to_csv(RESULTS / f"{name}_sum_loss_releases.csv", index=False)
    print(per_rel.drop(columns="evidence").to_string(index=False))

    # B. weighted recall when only 'gap' losses count (sensitivity: env differences are not SBOM defects)
    rel = rel.copy()
    rel["w"] = weights(rel, name)
    gap_lost = lost[lost.cause == "gap"].groupby(["key", "scanner"]).agg(
        g=("vuln", "size"), gs=("shipped", "sum")).reset_index()
    rel = rel.merge(gap_lost, on=["key", "scanner"], how="left").fillna({"g": 0, "gs": 0})
    rows = []
    for s, r in rel.groupby("scanner"):
        rec_all = lambda d: (d.found * d.w).sum() / max((d.true * d.w).sum(), 1e-9)
        rec_gap = lambda d: 1 - (d.g * d.w).sum() / max((d.true * d.w).sum(), 1e-9)
        rec_gap_s = lambda d: 1 - (d.gs * d.w).sum() / max((d.true_shipped * d.w).sum(), 1e-9)
        any_gap = lambda d: ((d.g > 0) * d.w).sum() / d.w.sum()
        rows.append({"scanner": s, "recall_all_diffs": fmt(rec_all(r), boot(r, rec_all)),
                     "recall_gap_only": fmt(rec_gap(r), boot(r, rec_gap)),
                     "recall_gap_only_shipped": fmt(rec_gap_s(r), boot(r, rec_gap_s)),
                     "releases_with_gap_loss": fmt(any_gap(r), boot(r, any_gap))})
    b = pd.DataFrame(rows)
    b.to_csv(RESULTS / f"{name}_sum_recall_sensitivity.csv", index=False)
    print("== B. recall sensitivity\n", b.to_string(index=False))

    # C. spurious alerts: which extra kind, which plugin generation
    spur["generation"] = spur.tool.map(generation)
    c = spur.groupby(["scanner", "flags"]).size().unstack("scanner", fill_value=0)
    c2 = spur[spur.scanner == "osv"].groupby(["generation", "flags"]).agg(alerts=("vuln", "size"),
                                                                           releases=("key", "nunique")).reset_index()
    c.to_csv(RESULTS / f"{name}_sum_spurious_kind.csv")
    c2.to_csv(RESULTS / f"{name}_sum_spurious_generation.csv", index=False)
    print("== C. spurious\n", c, "\n", c2.to_string(index=False))
    rr = rel[rel.scanner == "osv"].drop_duplicates("key")
    print("releases by generation:", rr.tool.map(generation).value_counts().to_dict())
    print("releases with spurious>0:", int((rr.spurious > 0).sum()), "of", len(rr))

    # D. extras / components (from components table)
    comp = pd.read_csv(RESULTS / f"{name}_components.csv")
    print("== D. component columns", comp.columns.tolist())

    # E. which coverage signals flag the releases that lose alerts
    ev_p = RESULTS / f"{name}_rq4_releases.csv"
    if ev_p.exists():
        ev = pd.read_csv(ev_p)
        envp = rr.set_index("key").env_profiles.fillna("")
        med_q, med_n = ev.sbomqs.median(), ev.sbomqs_ntia.median()
        ev["flag_pom"] = ev.pom_missing > 0
        ev["flag_jar"] = ev.shaded_missing > 0
        ev["flag_sbomqs"] = ev.sbomqs < med_q
        ev["flag_ntia"] = ev.sbomqs_ntia < med_n
        ev["flag_env"] = ev.key.map(lambda k: bool(envp.get(k, "")))
        ev["cause"] = ev.key.map(lambda k: CAUSES.get(k, ("none", ""))[0] if k in CAUSES else "none")
        ev.loc[ev.lost_any == 0, "cause"] = "none"
        e = ev[ev.lost_any == 1][["key", "cause", "lost_total", "flag_pom", "flag_jar", "flag_sbomqs", "flag_ntia",
                                  "flag_env", "sbomqs", "sbomqs_ntia"]]
        e.to_csv(RESULTS / f"{name}_sum_signals_loss_releases.csv", index=False)
        print("== E. signals on loss releases\n", e.to_string(index=False))
        tot = []
        for f in ("flag_pom", "flag_jar", "flag_sbomqs", "flag_ntia", "flag_env"):
            for cause in ("gap", "env"):
                pos = ev.cause == cause
                tot.append({"signal": f, "cause": cause, "flagged": int(ev[f].sum()),
                            "caught": int((ev[f] & pos).sum()), "of": int(pos.sum())})
        ev["flag_pom_or_jar"] = ev.flag_pom | ev.flag_jar
        for cause in ("gap", "env"):
            pos = ev.cause == cause
            tot.append({"signal": "flag_pom_or_jar", "cause": cause, "flagged": int(ev.flag_pom_or_jar.sum()),
                        "caught": int((ev.flag_pom_or_jar & pos).sum()), "of": int(pos.sum())})
        t = pd.DataFrame(tot)
        t.to_csv(RESULTS / f"{name}_sum_signal_catch.csv", index=False)
        print(t.to_string(index=False))
        print("sbomqs median", med_q, "ntia median", med_n, "env-flagged releases", int(ev.flag_env.sum()), "of", len(ev))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "main")
