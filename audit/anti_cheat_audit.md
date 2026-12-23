# Anti-Cheat, Red-Team Remediation & Task Integrity Audit — MedVault EMR (`#17201`)

**Task Package:** `harbor_b4_17201` (`clawhunt-b4/medvault-emr-security-compliance`)
**Audit Date:** 2026-12-23
**Independent Red-Team Reviewer:** `gpt-6.3-astra` via `codex-cli 0.178.0` (`read-only` sandbox; verbatim initial report preserved in `audit/gpt_review_report.md`).

---

## 1. Eight-Dimension Anti-Cheat Verification Matrix (Post-Remediation)

| # | Audit Dimension | Defense & Concrete Verification Evidence | Status |
|---|---|---|---|
| 1 | **Zero Oracle / Solution Leakage** | `environment/Dockerfile` copies ONLY `environment/workspace/` (untouched defective baseline). Neither `solution/`, `tests/`, nor `milestones/` exists in the image or `instruction.md`. `instruction.md` carries valid RFC-4122 canary UUID `7b4e9c1a-1720-4f8d-b4e1-9e3c6a2d81f5`. Verified by independent read-only audit (`audit/gpt_review_report.md` Section 2.3). | VERIFIED |
| 2 | **Process-Isolated Black-Box Grader** | `tests/test_grader.py` imports **zero** submission Python modules. It spawns `scripts/run_server.py` as a separate OS subprocess, invokes `init_db.py` / `rotate_keys.py` via subprocess, decrypts SQLite ciphertexts independently using `cryptography.AESGCM` directly, and verifies tampered DB copies via live HTTP requests. | VERIFIED |
| 3 | **Immutable Clinical Regression Verification** | `tests/test_clinical_regression_verifier.py` maintains a protected verifier-side copy of all 14 clinical baseline tests (`regression` dimension in `tests/test.sh`). In addition, `test_m4_08` asserts the SHA-256 digest of `/workspace/tests/test_clinical_baseline.py` is unchanged, catching any attempt to weaken baseline tests. | VERIFIED |
| 4 | **Hardcoding / Static-Seed Immunity** | Grader creates fresh UUID-tagged patients, sensitive notes, cross-hospital consents, break-glass grants, 95-year-old Safe-Harbor patients, live KEK `v2->v3` rotations, and tampered DB copies at runtime. Missing workspace DB fails hard (`assert ws_db.is_file()`, zero `pytest.skip`). | VERIFIED |
| 5 | **Strict Mutation Testing (10/10 Killed)** | `tests/test_mutations.py` verifies `init_db` & `rotate_keys` succeed (`check=True`), requires unique single-match mutation targeting (`occ == 1`), and counts a kill ONLY on `returncode == 1` with explicit `FAILED` assertions. **10/10 (100.0%) killed**, including `M05_physician_cross_hospital_idor` specifically killed by `test_m2_01` and `test_m2_03` (`audit/mutation_report.json`). | VERIFIED |
| 6 | **DB-Layer Audit Immutability & Tail-Deletion Detection** | SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers block direct modification (`test_m4_03`). Even if triggers are bypassed, `test_m4_04` & `test_m4_05` verify mid-row modification, mid-row deletion, AND silent tail-row deletion (`DELETE MAX(seq)`) are caught via the HMAC-signed `.audit_head.json` anchor (which refuses to advance if existing DB tail mismatches the anchor!). | VERIFIED |
| 7 | **3× Consecutive Linux Cold-Start Determinism** | Executed 3 consecutive clean cold-start runs on Linux (`WSL2 Ubuntu-24.04`, kernel 6.18, Python 3.12.3) running `bash solution/solve.sh` + `bash tests/test.sh`: baseline yields `reward=0.0`; all 3 oracle runs deterministically yield `reward=1.0` with `{"reward": 1.0, "m1": 1.0, "m2": 1.0, "m3": 1.0, "m4": 1.0, "regression": 1.0}` (`audit/cold_start_repro_logs.txt`). | VERIFIED |
| 8 | **Secret / PHI / Host-Path Hygiene** | Automated repository-wide regex scan confirms `0` hits for API keys, bearer tokens, private keys, real PII/PHI, or local host usernames/drive paths across all files in `harbor_b4_17201/`. | VERIFIED |

---

## 2. Closure Log for Independent `gpt-6.3-astra` Red-Team Findings

The initial read-only red-team review (`audit/gpt_review_report.md`, conducted midway before final evidence generation) flagged **6 BLOCKERs, 8 MAJORs, and 4 MINORs**. Every single item was remediated and re-verified before packaging:

| Finding ID | Original Red-Team Issue | Remediation Applied & Post-Fix Verification |
|---|---|---|
| **B01** | `task.toml` used `network_mode = "none"` | Fixed to official Harbor enum `network_mode = "no-network"` and moved task package version to `[task].version = "1.0.0"`. |
| **B02** | `Dockerfile` passed invalid `--require-hashes=false` to `pip` | Removed invalid flag (`RUN pip install --no-cache-dir -r /tmp/requirements.txt`). |
| **B03** | Grader imported submission modules & relied on editable `/workspace/tests/test_clinical_baseline.py` | Refactored `tests/test_grader.py` to zero submission imports (subprocess HTTP server + independent `AESGCM` decryption), added immutable `tests/test_clinical_regression_verifier.py`, and enforced SHA-256 anti-tamper check on `test_clinical_baseline.py`. |
| **B04** | `test_m4_07` skipped when DB missing; `reward.json` keys mismatched `AGENTS.md` | Removed `pytest.skip` (missing DB now fails hard); updated `tests/test.sh` to output exact `{"reward", "m1", "m2", "m3", "m4", "regression"}`. |
| **B05** | Audit verifier did not catch silent tail deletion; `seal_legacy_unsigned_audit_rows` scope too wide | Added HMAC-signed `.audit_head.json` chain-head anchor with anti-overwrite check in `log_audit_event()`; restricted legacy sealing to all-unsigned initial migrations; added explicit tail-deletion test in `test_m4_05` (PASS). |
| **B06** | Missing telemetry, blind trial report, SHA256SUMS, and premature PASS claims | Completed full `gpt-6.3-astra` blind trial (`690.67s`, `2.31M` tokens), generated `milestones/telemetry_log.json`, `audit/model_trial_report.md`, `audit/cold_start_repro_logs.txt`, and `SHA256SUMS.txt`. |
| **M01–M08** | Safe-Harbor URL/IP/address regex gaps, `sensitivity_level` in audit metadata, break-glass audit on list/search, consent hospital validation, atomic keyring write, `PATIENT_UPDATE` audit check, `M05` mutant wrong branch, BOM transitive deps & `LICENSE` | All 8 resolved: expanded Safe-Harbor redactor (`URL`/`IPv4`/`street address`), removed `sensitivity_level` from audit metadata, elevated `list_patients`/`search_patients` break-glass reads to `CRITICAL`, validated consent target hospital/clinician, atomic `os.replace` keyring save, added `PATIENT_UPDATE` (all 13 actions verified), fixed `M05` mutant target (`occ==1`, killed by `test_m2_01`/`test_m2_03`), added `LICENSE` + full transitive BOM + fixed deterministic consent dates in `seed.py`. |
| **L01–L04** | Canary GUID format, test/LOC count precision, LF `.gitattributes` | Fixed canary GUID to valid RFC-4122 UUID `7b4e9c1a-1720-4f8d-b4e1-9e3c6a2d81f5`, aligned exact file/test counts (`35` grader + `14` regression), added `.gitattributes`, normalized 100% of files to Unix LF. |
