# Complete Yet Blind: data and code

Replication package for the article *Complete Yet Blind: How Firmware SBOMs Miss Known Vulnerabilities, Measured
against Build-Time Ground Truth* (A. Chenna, Université de Batna 2).

The study measures post-hoc SBOM generation and vulnerability scanning on official OpenWrt firmware images against
ground truth recorded by the OpenWrt build: the package database inside each image, the upstream identifier (CPE)
that OpenWrt declares for each package, and the patches of each package source at the release commit.

## Contents

| Folder | What it holds |
|---|---|
| `protocol/` | The protocol, hypotheses and analysis plan fixed before the main campaign (`protocol_fr.md`, French original) and an English summary with every later amendment (`PROTOCOL.md`). |
| `kaggle/` | The scripts that ran on Kaggle (CPU, internet): main campaign (`main_run.py`, three shards), complementary pass for chain R (`followup_run.py`), OpenWrt's own SBOM scanned as published and converted (`oraw_run.py`), and the cve-bin-tool diagnostics (`cvebin_debug.py`, `cvebin_run.py`). |
| `kaggle_out/` | Every output of those runs: per image, the ground truth, the Syft and Trivy SBOMs, and the Grype results of each chain (`s1`, `s2`, `s3`, `fu1` to `fu3`); compact per-image Grype results on OpenWrt's SBOMs (`oraw/compact`); the 40 OpenWrt SBOMs (`official_bom`). |
| `oracle/` | The vulnerability oracle: CPE map built from the OpenWrt package indexes and Makefiles (`dataset/cpe_map.json`), source metadata with backported CVEs per release (`meta/`), the NVD API 2.0 snapshot per product (`nvd/`), the CVE List v5 records (`cve5/`), and `oracle.py`. |
| `analysis/` | `run_all.sh` regenerates every number, figure and the audit sheet; `analyze.py` (per-image measures, cluster bootstrap), `make_fills.py` (numbers quoted in the article), `official_bom.py`, `compact_oraw.py`, `make_audit_sheet.py`; results in `analysis/out/`. |
| `figures/` | Figure scripts and rendered figures; `fig3_losses` is Fig. 1 of the article, and the other figures give the same results per release (`fig2_recall`), by class of report outside the oracle (`fig4_false_alarms`) and as a design overview (`fig1_pipeline`). |
| `audit/` | The blinded hand-audit workbook (60 package-CVE pairs in five strata), not answered: the audit was not carried out (`protocol/PROTOCOL.md`, note N6). Its key (`audit_key.csv`: stratum and the study's expected answers) is kept apart so that an independent auditor can fill the workbook first; `make_audit_sheet.py --summary` then computes the agreement per stratum. |

## Pinned tools and data

- Syft 1.57.2, Trivy 0.76.2, Grype 0.122.1 with the database archive
  `vulnerability-db_v6.1.10_2026-11-23T00:24:20Z` (SHA-256 `3d24f57cd3587e2c73f686decc7ad04b213d1f3575bcf1dd847e42df94560f14`).
- cve-bin-tool 3.4 could not build its vulnerability database on 26 November 2026 (see `protocol/PROTOCOL.md`, note N3).
- NVD API 2.0 snapshot of 23 November 2026; CVE List v5 records of 26 November 2026.
- Images: OpenWrt releases 21.02.7, 22.03.7, 23.05.6, 24.10.0, 24.10.8 and 25.12.6, ten targets, three profiles per
  target drawn with a fixed seed; each image is verified against the SHA-256 digest that OpenWrt publishes.

## Reproducing the results

```sh
pip install matplotlib openpyxl
sh analysis/run_all.sh
```

The script compacts the OpenWrt SBOM scans, runs the analysis with and without the parser correction of note N2,
writes `analysis/out/` and the numbers of the article, and redraws the figures. The Kaggle scripts re-run the whole
campaign from the public OpenWrt download server; shard scripts are produced from `main_run.py` and
`followup_run.py` by setting `SHARD` to 1, 2 or 3.

## Licence

Code: MIT licence. Data produced by this study: CC BY 4.0. OpenWrt SBOMs, NVD data and CVE records remain under the
terms of their publishers.
