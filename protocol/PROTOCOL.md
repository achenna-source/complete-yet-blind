# Protocol (English summary)

The protocol was fixed on 23 November 2026, before the main campaign; the French original is `protocol_fr.md`. The
pilot (20 images) served to design it and is not part of the corpus. Later changes are listed at the end, dated, with
whether they were made before or after results were read.

## 1. Corpus

- Releases 21.02.7, 22.03.7, 23.05.6, 24.10.0, 24.10.8 and 25.12.6 (the first with an apk package database).
- Ten targets present in all six releases: ath79/generic, lantiq/xrx200, ramips/mt7621, ramips/mt76x8, ipq40xx/generic,
  mvebu/cortexa9, mediatek/mt7622, rockchip/armv8, bcm27xx/bcm2711, x86/64.
- Three profiles per release and target, drawn with a fixed seed ("release|target") among those with a SquashFS
  sysupgrade or combined image; about 156 images.
- Each image is checked against the SHA-256 digest in `profiles.json`; images that fail or cannot be extracted are
  excluded and counted.

## 2. Ground truth

- Inventory: the package database written into the image by the build (`/usr/lib/opkg/status`, `/lib/apk/db/installed`).
- Files of each package: `info/*.list` (opkg) or the apk database entries.
- Upstream identity: the CPE declared by OpenWrt (`CPE-ID` in the package index for 21.02 to 24.10, `PKG_CPE_ID` in the
  Makefile at the release commit for 25.12).

## 3. Conditions and chains

| Code | SBOM | Scanner |
|---|---|---|
| A | Syft on the published image | Grype |
| B | Syft on the image without its package database | Grype |
| T-A, T-B | Trivy (rootfs), both conditions | Trivy |
| C-A, C-B | cve-bin-tool, both conditions | cve-bin-tool |
| O | OpenWrt's own CycloneDX SBOM (from 23.05.1) | Grype |
| A3 | A retyped as generic packages, revision suffix removed | Grype |
| R0 | A3 with the CPE declared by OpenWrt | Grype |
| R | R0 followed by removal of CVEs fixed by backported patches | Grype |

Pinned versions: Syft 1.57.2, Grype 0.122.1, Trivy 0.76.2, cve-bin-tool 3.4.

## 4. Vulnerability oracle

For each ground-truth package with a declared CPE and a comparable upstream version: every NVD CVE whose configuration
cites the declared vendor and product; kept when the upstream version is the vulnerable version or lies within the
vulnerable range (platform AND-nodes ignored); removed when its identifier appears in a file of the package's
`patches/` directory at the release commit. Kernel packages, packages without a declared CPE and source-control
snapshot versions are left out and counted. About 50 package-CVE pairs are checked by hand by the author (redesigned before execution, see N5; not carried out, see N6).

## 5. Measures and statistics

Inventory recall, precision and version exactness; identity (purl, CPE with revision suffix, duplicates, unknown
versions) and the minimum elements of BSI TR-03183-2 v2.1.0 and NTIA; oracle recall per chain, reports outside the
oracle by class, causes of misses (routing, naming, version, binary-only) from A, A3 and R0; 24.10.8 against 25.12.6.
Means per release with 95% intervals from 2,000 bootstrap resamples of (release, target) clusters.

## 6. Hypotheses (fixed before the main campaign)

- H1. Trivy produces no component on any OpenWrt image, whatever the database format.
- H2. On opkg releases, chain A reports less than 20% of the oracle, and A and B differ by less than 5 points.
- H3. Retyping alone (A3) raises recall without exceeding 50%; full repair R0 exceeds 80%.
- H4. apk (25.12.6) brings the purl rate above 95% without lifting chain A above 50%.
- H5. OpenWrt's own SBOM (O) beats chain A but stays below 60%.
- H6. Without the backport filter, at least 10% of the CVEs reported by R0 are backported fixes.

## 7. Later changes

- **M1 (23 November 2026, before any result was read).** The "-stable" channel suffix is removed from upstream
  versions (wolfSSL 5.5.3-stable is 5.5.3 in the NVD). Measured as chain R in a complementary pass.
- **M2 (23 November 2026, after shards 1 and 2 were read).** NVD snapshot extended to every product declared by the
  images' control files (31 products instead of 23); a separate class for reports on oracle packages whose CVE has no
  NVD configuration citing the product ("unconfirmable"); complementary pass for chain R.
- **M3 (26 November 2026, after shards 1 and 2 were read).** NVD configurations alone proved incomplete (for
  CVE-2025-27809 the NVD cites only mbed TLS before 2.28.10, while the CNA also lists 3.0.0 to 3.6.3). A CVE now enters
  the oracle when the NVD configuration or the CNA/ADP "affected" data of the CVE List v5 record covers the version.
  Candidates: the NVD CVEs of the product plus every CVE that any measured chain reports on the package (the same set
  for all chains). The source of each oracle CVE is reported, and recall against the NVD-only oracle is given.
- **N1 (26 November 2026, compute limit, before shard 3 was read).** From 24.10.8, every kernel module declares the
  kernel CPE and one Grype run on R0 takes about 25 minutes per image. Kernel packages receive no declared CPE in R0
  (their CVEs are outside the oracle; no module had a declared CPE in shards 1 and 2), and condition O for 24.10.8 and
  25.12.6 is taken from the converted scans of the `fwsbom-oraw` run (same Grype, database and conversion).
- **N2 (26 November 2026, parser correction found while preparing the audit).** Some CNA records write ranges as text in
  the version field ("< 2.41.4", ">= 2.39, < 2.41.5", "before 2.81"); single comparisons and single-clause ranges are
  now parsed, multi-branch prose is ignored. The analysis is run with and without the correction.
- **N3 (26 November 2026, cve-bin-tool).** cve-bin-tool 3.4 could not build its database: the NVD API path stops on a
  statistics endpoint that now returns HTML, the default path aborts on a GitLab Advisory Database record holding
  several YAML documents, and the JSON mirror path loads no record. cve-bin-tool is reported as not measurable.
- **N4 (26 November 2026, Grype database of shard 3, found in review).** The main script ran `grype db update`
  instead of importing the pinned archive and did not disable automatic updates at scan time. Shards 1 and 2 received
  the pinned archive of 23 November; shard 3 first received the archive of 25 November. The script now imports the
  pinned archive (checksum verified) with automatic updates disabled; shard 3 was run again, and the number of CVEs
  reported by every chain on every image was identical. The first run is kept apart and not used.
- **N5 (27 November 2026, after a critical review, before the audit).** CNA/ADP products are matched by exact name or a
  declared alias only (no substring matching; no oracle entry depended on it). A sensitivity analysis with oracle
  candidates from the NVD product snapshot only is reported (53 of the 108 entries supported only by CVE-record data
  entered through chain-reported candidates). The protocol fixed no decision rule: hypotheses are judged on the pooled
  mean (a choice made after the results were read) and per release; H2 is reported as undecided. Pooled recalls also
  get release-level bootstrap intervals. The hand audit was redesigned before it was carried out: 60 pairs in five
  strata of 12, shuffled and shown without the study's decision or evidence; the author answers two questions from
  primary sources; agreement is reported per stratum with exact intervals; the key is kept in `audit/audit_key.csv`.
- **N6 (27 November 2026, deviation, before submission).** The hand audit of N5 was not carried out. No answer was
  recorded and no agreement was computed. The article states the deviation and quotes no audit result; the accuracy
  of the oracle rests on its rules and on the reported sensitivity analyses (source of every oracle CVE, oracle
  without chain-supplied candidates, NVD-only oracle). The blinded workbook (`audit/audit_sheet.xlsx`, unanswered)
  and its key are released so that the oracle can be checked independently.
