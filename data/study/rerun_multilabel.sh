#!/bin/bash
# Rebuild inventories with the multi-label matcher and the fixD23 variant, scan, controlled check, analysis.
set -e
cd "$(dirname "$0")/../.."
docker start study-mvn >/dev/null
.venv/bin/python -m study.inventory pilot --jobs 3
.venv/bin/python -m study.inventory main --jobs 3
.venv/bin/python -m study.inventory combo --jobs 3
.venv/bin/python -m study.scan all
.venv/bin/python -m study.scan combo
.venv/bin/python -m study.analyze pilot > data/study/analyze_pilot.log 2>&1
.venv/bin/python -m study.analyze main > data/study/analyze_main.log 2>&1
.venv/bin/python -m study.combo report > data/study/combo_report.log 2>&1
.venv/bin/python -m study.coverage main > data/study/coverage_main.log 2>&1
.venv/bin/python -m study.summarize pilot > data/study/summarize_pilot.log 2>&1
.venv/bin/python -m study.summarize main > data/study/summarize_main.log 2>&1
echo RERUN_DONE
