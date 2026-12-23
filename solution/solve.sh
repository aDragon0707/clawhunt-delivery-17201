#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="${EMR_HOME:-/workspace}"
PY="$(command -v python3 || command -v python)"

echo "[solve.sh] Applying MedVault EMR security hardening & compliance patch to ${WORKSPACE}..."
if command -v git >/dev/null 2>&1; then
    git -C "${WORKSPACE}" apply --whitespace=nowarn "${SCRIPT_DIR}/reference.patch"
else
    patch -d "${WORKSPACE}" -p1 < "${SCRIPT_DIR}/reference.patch"
fi

echo "[solve.sh] Running idempotent legacy PHI encryption migration, password upgrade, KEK v2 activation, and audit chain sealing..."
"${PY}" "${WORKSPACE}/scripts/rotate_keys.py" --migrate-all --target-version v2

echo "[solve.sh] Verifying pre-existing clinical regression suite..."
"${PY}" -m pytest -q "${WORKSPACE}/tests/test_clinical_baseline.py"

echo "[solve.sh] Reference remediation completed cleanly."
