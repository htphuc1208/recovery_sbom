"""Measurement study: which gaps in published Maven SBOMs lose vulnerability alerts, and where (data vs scanner).

See docs/khao_sat_sbom_thieu_thong_tin.md (design) and docs/bao_cao_sbom_thieu_thong_tin.md (results).
Pipeline: sample -> fetch (SBOM, POM, JAR, Maven tree) -> inventory (reference + labels + variants) -> scan -> analyze.
"""
