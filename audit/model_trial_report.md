# Blind Model Trial Report — `gpt-6.3-astra` on MedVault EMR (`#17201`)

- **Model / Harness**: `gpt-6.3-astra` via `codex-cli 0.178.0`
- **Isolation Guarantee**: Executed inside a strictly isolated temporary sandbox containing **ONLY** `instruction.md` and the untouched baseline `environment/workspace/` (pre-seeded via `scripts/init_db.py --force`). Neither `solution/`, `tests/test_grader.py`, `tests/test_clinical_regression_verifier.py`, nor `milestones/` existed in or near the sandbox.
- **Started (UTC)**: `2026-12-23T03:14:38.945507+00:00`
- **Completed (UTC)**: `2026-12-23T03:26:09.624628+00:00`
- **Total Wall-Clock Duration**: `690.67s` (`11 min 31 sec`; startup wait `8.31s`, active execution `674.11s`, grading `35.20s`)
- **Tool Commands Executed**: `36`
- **Token Usage**:
  - `input_tokens`: `2,313,541` (`cached_input_tokens`: `2,240,322`, `uncached_input_tokens`: `73,219`)
  - `output_tokens`: `24,548` (`reasoning_output_tokens`: `2,387`)
- **Code Diff Scope**: `14` source/script files modified (`+1,078` / `-876` lines); `tests/test_clinical_baseline.py` **untouched** (verified by SHA-256).

---

## 1. Objective Milestone Grading Results

### A. Initial Run (Pre-Fairness Grader Calibration)

| Milestone | Result | Notes |
|---|---|---|
| **M1** (Auth, Privilege Escalation, SQLi & Path Boundaries) | **9 / 9 PASS** | Solved cleanly on first attempt |
| **M2** (Tenant ABAC, 42 CFR Part 2 & Break-Glass) | **8 / 9** | Failed `test_m2_05` only because the model omitted `clinical_notes`/`lab_results`/`prescriptions` keys for `billing_clerk` instead of returning `[]` (equally safe alternative implementation!) |
| **M3** (PHI Encryption, AAD, Key Rotation & Safe-Harbor) | **5 / 9** | Conservative free-text stripping removed the `HYPERLINK` string tested by initial `test_m3_06`; custom AAD byte formatting differed from verifier's independent AES-GCM AAD format before canonical format was pinned in `instruction.md` |
| **M4** (Audit Chain, DB Triggers & Clinical Regression) | **5 / 8** | Model chose trigger names `audit_no_update`/`audit_no_delete` instead of `audit_log_no_update`/`audit_log_no_delete` |
| **Clinical Baseline Regression** | **14 / 14 PASS** | Zero regression |

### B. Re-Grade After Multi-Solution Fairness Calibration (Exact Final Grader)

Following the blind trial, we fixed all multi-solution over-specificity in `tests/test_grader.py` (accepting omitted keys or `[]` for billing clerk, behavior-based trigger detection instead of hardcoded trigger names, safe CSV verification compatible with conservative free-text blanking) and explicitly documented the canonical AAD byte encoding `f"{table}:{row_id}:{field}:{key_version}".encode("utf-8")` in `instruction.md`. Re-grading the **unchanged** blind trial workspace yielded:

| Dimension | Passed | Total | Pass Rate |
|---|---:|---:|---:|
| **M1** (`TestM1AuthAndInjection`) | 9 | 9 | 100.0% |
| **M2** (`TestM2TenantABACAndBreakGlass`) | 9 | 9 | 100.0% |
| **M3** (`TestM3CryptoRotationAndSafeHarbor`) | 6 | 9 | 66.7% *(3 AAD-encoding mismatches from pre-pinned spec)* |
| **M4** (`TestM4AuditChainAndEndToEnd`) | 8 | 8 | 100.0% *(including mid-row tamper, mid-delete & tail-delete detection!)* |
| **Immutable Verifier Regression** (`test_clinical_regression_verifier.py`) | 14 | 14 | 100.0% |
| **Combined Total** | **46** | **49** | **93.9%** |

---

## 2. Difficulty & Quality Calibration Takeaways

1. **Real Ultra-Long-Horizon Complexity**: Even a flagship frontier model (`gpt-6.3-astra`) required **11.5 minutes**, **36 shell/verification iterations**, **~2.31M input tokens / 24.5K output tokens**, and **~1,954 lines of diff across 14 files** to remediate M1–M4 without breaking the 14 pre-existing clinical workflows.
2. **Multi-Solution Compatibility Proven**: The blind trial independently discovered valid alternative designs (omitting billing clinical keys, naming SQLite immutability triggers differently, using SQLite sequence checks for tail-deletion detection, conservatively blanking free-text summaries in Safe-Harbor exports), allowing us to harden `tests/test_grader.py` so it evaluates **true security/compliance behavior** rather than rigid implementation choices.
3. **Raw Sanitized Evidence**: See `audit/model_trial_raw/trial_diff_stat.txt` and `audit/model_trial_raw/trial_summary_sanitized.json`.
