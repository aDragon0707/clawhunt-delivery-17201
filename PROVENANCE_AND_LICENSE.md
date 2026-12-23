# Provenance, Data Compliance, and Licensing Statement

**Task / Order ID:** ClawHunt Order `#17201` (`B4 安全加固与合规改造·医疗 EMR·专家·#08188`)
**Package Name:** `harbor_b4_17201` (`clawhunt-b4/medvault-emr-security-compliance`)
**Author:** Evan (`mlj-doc-agent`, Independent Clean-Room Engineering)
**Date:** 2026-12-23
**Primary License:** Apache License 2.0 (see `LICENSE`) + explicit AI training/evaluation/adaptation grant below.

---

## 1. Originality & Clean-Room Construction

1. **Clean-Room Authorship**: All task files in `harbor_b4_17201/` — including `task.toml`, `instruction.md`, `environment/Dockerfile`, the MedVault EMR baseline package under `environment/workspace/emr/` (16 Python files, ~1,767 baseline LOC across 13 core modules + 3 package initializers), CLI tools under `environment/workspace/scripts/`, the 14-test baseline clinical regression suite `environment/workspace/tests/test_clinical_baseline.py`, the reference remediation `solution/reference.patch` and `solution/solve.sh`, the process-isolated black-box grader `tests/test_grader.py`, `tests/test_clinical_regression_verifier.py`, and `tests/test.sh`, the 10-mutant harness `tests/test_mutations.py`, and all four milestone checkpoint verifiers under `milestones/checkpoints/` — were authored from scratch specifically for Order `#17201`.
2. **No "Remove OSS Implementation & Re-Specify" Fabrication**: No existing open-source EMR repository (such as OpenEMR, GNU Health, or Bahmni) was cloned, stripped, or repackaged. All cross-module security and compliance interdependencies were purposefully designed from first principles.

---

## 2. Synthetic Data & Privacy Hygiene Guarantee

- **Zero Real PHI / PII**: All three hospitals (`Northgate General Hospital`, `Riverview Specialty Clinic`, `Metro Oncology Center`), all twelve clinician profiles, all twelve seeded patients (and all dynamically generated runtime test patients), all synthetic SSNs (`901-00-xxxx`, `902-00-xxxx`, `903-00-xxxx` — SSA unallocated 900-series range), all synthetic phone numbers (`555-010/020/030-xxxx` — fictional 555 test exchange), all synthetic emails (`*.example.invalid` — RFC 2606 reserved non-routable TLD), and all clinical notes/labs/prescriptions are **100% fictional synthetic test fixtures**.
- **Zero Production Secrets or Credentials**: Fixed keys inside `emr/config.py` (`DEFAULT_KEYRING`) are explicitly marked in code as **SANDBOX-ONLY NON-PRODUCTION TEST FIXTURES**. No real API keys, user tokens, private certificates, or personal host paths exist anywhere in this package.

---

## 3. Open-Source Dependencies & Build Reproducibility

All third-party build and runtime dependencies are standard open-source components enumerated with versions and SPDX identifiers in `BOM.csv`:

| Component | Version | License (SPDX) | Upstream |
|---|---|---|---|
| `python:3.12.9-slim-bookworm` | `3.12.9` | `PSF-2.0` | https://hub.docker.com/_/python |
| `cryptography` (direct pip; transitive: `cffi`, `pycparser`) | `44.0.2` | `Apache-2.0 OR BSD-3-Clause` | https://pypi.org/project/cryptography/44.0.2/ |
| `pytest` (direct pip; transitive: `iniconfig`, `packaging`, `pluggy`) | `8.3.5` | `MIT` | https://pypi.org/project/pytest/8.3.5/ |
| `sqlite3` (Python stdlib) | bundled with Python 3.12 | `blessing` | https://www.sqlite.org/copyright.html |
| Debian Bookworm runtime utilities (`bash`, `ca-certificates`, `git`, `patch`, `sqlite3`) | bookworm-slim | `GPL-3.0-or-later` / `GPL-2.0-only` / `MIT` | https://www.debian.org/ |

*Build vs. Runtime Offline Note*: `environment/Dockerfile` fetches pinned wheels and Debian runtime utilities during image build; once built, **task runtime executes 100% offline (`network_mode = "no-network"` in `task.toml`)** with zero external service calls.

---

## 4. Grant of Rights (AI Model Training, Evaluation & Adaptation)

Consistent with `LICENSE` (Apache License 2.0), the author explicitly grants the client and ClawHunt platform a **perpetual, worldwide, non-exclusive, irrevocable, royalty-free license** to use, copy, execute, modify, adapt, rewrite, create derivative works from, and incorporate all original code, documentation, task specifications, synthetic datasets, reference solutions, grading harnesses, mutation tests, milestone checkpoints, and audit artifacts in this repository for:

1. **AI model training, fine-tuning, reinforcement learning, and synthetic data generation**;
2. **AI agent and model evaluation, benchmarking, and automated grading**;
3. **Derivative task authoring, rewriting, and benchmark redistribution**.
