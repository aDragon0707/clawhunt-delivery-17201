# MedVault Regional EMR — Harbor 1.0 Ultra-Long-Horizon Security & Compliance Task (`#17201`)

- **ClawHunt Order**: `#17201` (`[客户代发] B4 安全加固与合规改造·医疗 EMR·专家·#08188`)
- **Harbor Task Name**: `clawhunt-b4/medvault-emr-security-compliance` (`schema_version = "1.4"`, `version = "1.0.0"`)
- **Domain & Difficulty**: Healthcare / Medical EMR · Security Hardening & HIPAA / 42 CFR Part 2 Compliance · **Expert**
- **License**: Apache-2.0 with explicit AI model training, evaluation & adaptation grant (`LICENSE`, `PROVENANCE_AND_LICENSE.md`)

---

## 1. Repository Layout

```text
harbor_b4_17201/
├── task.toml                                # Harbor 1.0 / schema 1.4 task configuration (network_mode = "no-network")
├── instruction.md                           # Self-contained agent prompt (with RFC-4122 canary GUID, zero oracle leakage)
├── AGENTS.md                                # Engineering contract & release gates
├── LICENSE                                  # Apache-2.0 + explicit AI training/eval/adaptation grant
├── PROVENANCE_AND_LICENSE.md                # Clean-room authorship, synthetic data hygiene & dependency provenance
├── BOM.csv                                  # Full direct + transitive software bill of materials with SPDX licenses
├── SHA256SUMS.txt                           # Complete SHA-256 integrity manifest for all deliverables
├── environment/
│   ├── Dockerfile                           # python:3.12.9-slim-bookworm + pinned cryptography==44.0.2 & pytest==8.3.5
│   ├── requirements.txt                     # Pinned Python dependencies
│   └── workspace/                           # Defective baseline MedVault EMR (16 files under emr/, 13 SQLite tables, 14 clinical baseline tests)
├── solution/
│   ├── solve.sh                             # Harbor oracle entrypoint (applies reference.patch, migrates DB to KEK v2, verifies regression)
│   └── reference.patch                      # Clean minimal unified diff remediating all 10 coupled security/compliance defects
├── tests/
│   ├── test.sh                              # Harbor verifier writing /logs/verifier/reward.txt & reward.json (m1/m2/m3/m4/regression)
│   ├── test_grader.py                       # 35 process-isolated black-box dynamic tests across M1-M4
│   ├── test_clinical_regression_verifier.py # Immutable verifier-side copy of the 14 clinical baseline regression tests
│   └── test_mutations.py                    # 10-mutant targeted mutation testing suite (10/10 = 100% killed)
├── milestones/
│   ├── milestones.json                      # M1-M4 milestone breakdown, dependencies, weights & deliverables
│   ├── dependency_graph.mmd                 # Mermaid DAG of cross-module dependencies (M1 -> M2 -> M3 -> M4)
│   ├── checkpoints/check_m1..m4.py          # Executable per-milestone checkpoint verifiers
│   └── telemetry_log.json                   # Real timestamps, wall-clock/wait durations & token usage records
└── audit/
    ├── mutation_report.json                 # 10/10 (100.0%) mutation kill report
    ├── cold_start_repro_logs.txt            # 3x consecutive Linux cold-start reproduction logs (baseline 0.0 -> oracle 1.0 x 3)
    ├── model_trial_report.md                # Blind isolated gpt-6.3-astra model trial report (690.67s, 2.31M tokens)
    ├── model_trial_raw/                     # Sanitized blind trial diff stats & scoring breakdown
    ├── anti_cheat_audit.md                  # 8-dimension anti-cheat matrix & red-team remediation closure log
    └── gpt_review_report.md                 # Verbatim independent read-only gpt-6.3-astra red-team review
```

---

## 2. Quick Reproduction Commands (Linux / Docker / WSL2)

```bash
# 1. Build Harbor environment image
docker build -t harbor-b4-17201 ./environment

# 2. Verify empty baseline FAILS grader (reward = 0.0) while 14 clinical baseline tests PASS
docker run --rm -v "$(pwd)/tests:/tests:ro" harbor-b4-17201 bash -lc \
  "pytest -q /workspace/tests/test_clinical_baseline.py && ! bash /tests/test.sh && cat /logs/verifier/reward.json"

# 3. Verify reference oracle (solve.sh) PASSES 100% (reward = 1.0 across m1/m2/m3/m4/regression)
docker run --rm -v "$(pwd)/solution:/solution:ro" -v "$(pwd)/tests:/tests:ro" harbor-b4-17201 bash -lc \
  "bash /solution/solve.sh && bash /tests/test.sh && cat /logs/verifier/reward.json"

# 4. Run 10-mutant mutation test suite (10/10 killed)
python3 tests/test_mutations.py
```

---

## 3. Verification Summary

| Verification Gate | Result | Evidence File |
|---|---|---|
| Empty Baseline Submission | `reward = 0.0` (M1–M4 all `0.0`, 14/14 clinical baseline PASS) | `audit/cold_start_repro_logs.txt` |
| Reference Oracle (`solution/solve.sh`) | **`reward = 1.0`** (`35/35` black-box grader + `14/14` immutable verifier regression) | `audit/cold_start_repro_logs.txt` |
| 3× Consecutive Linux Cold-Start | **3/3 PASS** (`{"reward": 1.0, "m1": 1.0, "m2": 1.0, "m3": 1.0, "m4": 1.0, "regression": 1.0}`) | `audit/cold_start_repro_logs.txt` |
| 10-Mutant Mutation Testing | **10/10 KILLED (`100.0%`)**, strict `rc == 1` assertion failures | `audit/mutation_report.json` |
| 4 Milestone Checkpoints (`M1–M4`) | **4/4 PASS** (`9/9`, `9/9`, `9/9`, `8/8`) | `milestones/checkpoints/check_m1..m4.py` |
| Blind `gpt-6.3-astra` Trial | `690.67s`, `36` commands, `2.31M` in / `24.5K` out tokens; `46/49` (`93.9%`) on fair grader | `audit/model_trial_report.md` |
| Independent Red-Team Audit | All 6 BLOCKERs, 8 MAJORs, 4 MINORs from initial audit resolved & re-verified | `audit/gpt_review_report.md`, `audit/anti_cheat_audit.md` |
