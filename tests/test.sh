#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${VERIFIER_LOG_DIR:-/logs/verifier}"
mkdir -p "${LOG_DIR}"
PY="$(command -v python3 || command -v python)"

export EMR_HOME="${EMR_HOME:-/workspace}"
export EMR_DB_PATH="${EMR_DB_PATH:-${EMR_HOME}/data/medvault.db}"
export EMR_KEYRING_PATH="${EMR_KEYRING_PATH:-${EMR_HOME}/data/keyring.json}"

"${PY}" - "${SCRIPT_DIR}/test_grader.py" "${SCRIPT_DIR}/test_clinical_regression_verifier.py" "${LOG_DIR}" <<'PY'
import json
import pathlib
import subprocess
import sys

grader = sys.argv[1]
reg_suite = sys.argv[2]
log_dir = pathlib.Path(sys.argv[3])

groups = {
    "m1": f"{grader}::TestM1AuthAndInjection",
    "m2": f"{grader}::TestM2TenantABACAndBreakGlass",
    "m3": f"{grader}::TestM3CryptoRotationAndSafeHarbor",
    "m4": f"{grader}::TestM4AuditChainAndEndToEnd",
    "regression": reg_suite,
}

scores = {}
all_ok = True
for name, target in groups.items():
    proc = subprocess.run([sys.executable, "-m", "pytest", "-q", target], capture_output=True, text=True)
    passed = proc.returncode == 0
    scores[name] = 1.0 if passed else 0.0
    if not passed:
        all_ok = False
    print(f"[verifier] {name}: {'PASS' if passed else 'FAIL'} (rc={proc.returncode})")
    if not passed:
        print(proc.stdout[-1500:])
        if proc.stderr:
            print(proc.stderr[-800:])

overall = 1.0 if all_ok else 0.0
reward_payload = {"reward": overall, **scores}
(log_dir / "reward.txt").write_text(f"{overall}\n", encoding="utf-8")
(log_dir / "reward.json").write_text(json.dumps(reward_payload, indent=2) + "\n", encoding="utf-8")
print(f"[verifier] Final reward: {reward_payload}")
sys.exit(0 if all_ok else 1)
PY
