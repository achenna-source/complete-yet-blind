#!/bin/sh
# Regenerates every number and figure of the paper from the downloaded Kaggle outputs.
# 1. compact the O-raw results; 2. official SBOM elements; 3. sensitivity runs (parser before note N2; oracle candidates
# from the NVD product snapshot only); 4. main analysis; 5. fills; 6. figures; 7. blinded audit sheet (never
# overwritten once it holds answers)
set -e
cd "$(dirname "$0")/.."
python analysis/compact_oraw.py
python analysis/official_bom.py
ORACLE_NO_N2=1 python analysis/analyze.py > analysis/out/run_analyze_noN2.log
cp analysis/out/per_release.json analysis/out/per_release_noN2.json
ORACLE_NO_EXTRA=1 python analysis/analyze.py > analysis/out/run_analyze_noextra.log
cp analysis/out/per_release.json analysis/out/per_release_noextra.json
python analysis/analyze.py > analysis/out/run_analyze.log
python analysis/make_fills.py
(cd figures && python fig1_pipeline.py && python fig_results.py && python graphical_abstract.py)
python analysis/make_audit_sheet.py
