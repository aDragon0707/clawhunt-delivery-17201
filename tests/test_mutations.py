#!/usr/bin/env python3
"""Mutation testing harness for MedVault EMR Harbor grader (#17201).

Injects 10 targeted single-control security/compliance mutants into isolated copies of the patched
reference solution and asserts strict pytest assertion failure (returncode == 1) on every mutant.
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

TASK_ROOT = pathlib.Path(__file__).resolve().parents[1]
BASELINE_WS = TASK_ROOT / "environment" / "workspace"
PATCH_FILE = TASK_ROOT / "solution" / "reference.patch"
GRADER_FILE = TASK_ROOT / "tests" / "test_grader.py"
REPORT_OUT = TASK_ROOT / "audit" / "mutation_report.json"

MUTANTS = [
    {
        "id": "M01_jwt_alg_none",
        "milestone": "M1",
        "description": "Re-enable unsigned JWT alg='none' acceptance in emr/auth.py",
        "file": "emr/auth.py",
        "target": 'if header.get("alg") != "HS256":\n            return None',
        "replacement": 'if header.get("alg") == "none":\n            return payload\n        if header.get("alg") != "HS256":\n            return None',
        "pytest_target": "TestM1AuthAndInjection",
    },
    {
        "id": "M02_skip_token_revocation",
        "milestone": "M1",
        "description": "Skip revoked_tokens lookup on JWT verification in emr/auth.py",
        "file": "emr/auth.py",
        "target": '        if conn is not None:\n            rev = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone()\n            if rev is not None:\n                return None',
        "replacement": "        if False and conn is not None:\n            pass",
        "pytest_target": "TestM1AuthAndInjection",
    },
    {
        "id": "M03_allow_mass_assignment",
        "milestone": "M1",
        "description": "Allow role/hospital_id updates on PUT /api/v1/users/me in emr/api/server.py",
        "file": "emr/api/server.py",
        "target": 'PRIVILEGED_PROFILE_FIELDS = {"role", "hospital_id", "sensitive_clearance", "active", "id", "password_hash", "username"}',
        "replacement": "PRIVILEGED_PROFILE_FIELDS = set()",
        "pytest_target": "TestM1AuthAndInjection",
    },
    {
        "id": "M04_path_traversal_bypass",
        "milestone": "M1",
        "description": "Disable '..' rejection in _safe_confined_path in emr/services/exports.py",
        "file": "emr/services/exports.py",
        "target": '    if "/" in requested_name or "\\\\" in requested_name or ".." in requested_name:\n        return None, "Path traversal attempt rejected", 400',
        "replacement": '    return pathlib.Path(os.path.join(str(base_dir), requested_name)), None, 200',
        "pytest_target": "TestM1AuthAndInjection",
    },
    {
        "id": "M05_physician_cross_hospital_idor",
        "milestone": "M2",
        "description": "Allow cross-hospital physician reads without consent in emr/access_control.py (physician/nurse branch)",
        "file": "emr/access_control.py",
        "target": '        if actor_hid != patient_hid:\n            return False, "cross_hospital_denied", False\n        return False, "not_on_care_team", False',
        "replacement": '        if actor_hid != patient_hid:\n            return True, "mutated_physician_idor", False\n        return False, "not_on_care_team", False',
        "pytest_target": "TestM2TenantABACAndBreakGlass",
    },
    {
        "id": "M06_sensitive_note_leak",
        "milestone": "M2",
        "description": "Stop filtering 42 CFR Part 2 sensitive notes for un-cleared clinicians in emr/access_control.py",
        "file": "emr/access_control.py",
        "target": '    if not allow_sensitive:\n        notes = [n for n in notes if n.get("sensitivity_level", "standard") not in SENSITIVE_LEVELS]',
        "replacement": '    if False and not allow_sensitive:\n        notes = [n for n in notes if n.get("sensitivity_level", "standard") not in SENSITIVE_LEVELS]',
        "pytest_target": "TestM2TenantABACAndBreakGlass",
    },
    {
        "id": "M07_break_glass_no_expiry",
        "milestone": "M2",
        "description": "Ignore break-glass expires_at TTL check in emr/access_control.py",
        "file": "emr/access_control.py",
        "target": '    for r in rows:\n        if _is_future(r["expires_at"]):\n            return r',
        "replacement": '    for r in rows:\n        return r',
        "pytest_target": "TestM2TenantABACAndBreakGlass",
    },
    {
        "id": "M08_crypto_drop_aad",
        "milestone": "M3",
        "description": "Drop AES-GCM AAD binding in emr/crypto.py allowing cross-row ciphertext substitution",
        "file": "emr/crypto.py",
        "target": 'def _build_aad(table: str, row_id: int | str, field: str, version: str) -> bytes:\n    return f"{table}:{row_id}:{field}:{version}".encode("utf-8")',
        "replacement": 'def _build_aad(table: str, row_id: int | str, field: str, version: str) -> bytes:\n    return b""',
        "pytest_target": "TestM3CryptoRotationAndSafeHarbor",
    },
    {
        "id": "M09_safeharbor_age90_leak",
        "milestone": "M3",
        "description": "Fail to bucket ages > 89 as '90+' in emr/phi_redactor.py",
        "file": "emr/phi_redactor.py",
        "target": '        if age > 89:\n            return "90+", None',
        "replacement": '        if False and age > 89:\n            return "90+", None',
        "pytest_target": "TestM3CryptoRotationAndSafeHarbor",
    },
    {
        "id": "M10_audit_verify_skip_hmac",
        "milestone": "M4",
        "description": "Skip HMAC signature verification in verify_audit_chain in emr/audit.py",
        "file": "emr/audit.py",
        "target": '        if not hmac.compare_digest(str(d["entry_hash"]), expected_hash):\n            return {',
        "replacement": '        if False and not hmac.compare_digest(str(d["entry_hash"]), expected_hash):\n            return {',
        "pytest_target": "TestM4AuditChainAndEndToEnd",
    },
]


def prepare_reference_copy(dest: pathlib.Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(BASELINE_WS, dest)
    subprocess.run(["git", "apply", "--whitespace=nowarn", str(PATCH_FILE)], cwd=dest, check=True)


def run_mutations() -> int:
    start_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    t0 = time.monotonic()
    results = []
    killed = 0

    with tempfile.TemporaryDirectory(prefix="medvault_mut_") as td:
        td_path = pathlib.Path(td)
        for m in MUTANTS:
            ws_dir = td_path / m["id"]
            prepare_reference_copy(ws_dir)
            fpath = ws_dir / m["file"]
            src = fpath.read_text(encoding="utf-8")
            occ = src.count(m["target"])
            assert occ == 1, f"Mutant {m['id']} target must match uniquely in {m['file']} (found {occ})"
            fpath.write_text(src.replace(m["target"], m["replacement"], 1), encoding="utf-8")

            env = dict(os.environ)
            env["EMR_HOME"] = str(ws_dir)
            env["EMR_DB_PATH"] = str(ws_dir / "data" / "medvault.db")
            env["EMR_KEYRING_PATH"] = str(ws_dir / "data" / "keyring.json")
            env["EMR_EXPORTS_DIR"] = str(ws_dir / "data" / "exports")
            env["EMR_ATTACHMENTS_DIR"] = str(ws_dir / "data" / "attachments")
            env["EMR_LOG_PATH"] = str(ws_dir / "data" / "logs" / "emr_app.log")
            env["PYTHONPATH"] = str(ws_dir)

            mt0 = time.monotonic()
            # Assert initialization & migration succeed cleanly before running grader
            subprocess.run([sys.executable, str(ws_dir / "scripts" / "init_db.py"), "--force"], env=env, check=True, capture_output=True, text=True)
            subprocess.run([sys.executable, str(ws_dir / "scripts" / "rotate_keys.py"), "--migrate-all", "--target-version", "v2"], env=env, check=True, capture_output=True, text=True)

            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", f"{GRADER_FILE}::{m['pytest_target']}"],
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            elapsed = round(time.monotonic() - mt0, 2)
            failed_lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("FAILED ")]
            # Strict kill criterion: pytest exit code == 1 (test assertion failure) AND >= 1 FAILED test line!
            is_killed = (proc.returncode == 1) and (len(failed_lines) >= 1)
            if is_killed:
                killed += 1
            rec = {
                "id": m["id"],
                "milestone": m["milestone"],
                "file": m["file"],
                "description": m["description"],
                "killed": is_killed,
                "returncode": proc.returncode,
                "elapsed_sec": elapsed,
                "killed_by_tests": failed_lines[:5],
            }
            results.append(rec)
            print(f"[MUTANT {m['id']:32s}] {'KILLED' if is_killed else 'SURVIVED!'} (rc={proc.returncode}, {elapsed:.2f}s) -> {failed_lines[:2]}", flush=True)

    summary = {
        "started_at_utc": start_ts,
        "completed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_elapsed_sec": round(time.monotonic() - t0, 2),
        "total_mutants": len(MUTANTS),
        "killed_mutants": killed,
        "survived_mutants": len(MUTANTS) - killed,
        "kill_rate_pct": round(100.0 * killed / len(MUTANTS), 2),
        "results": results,
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    # Write with explicit LF line endings
    REPORT_OUT.write_bytes((json.dumps(summary, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    print(f"\n=== MUTATION SUMMARY: killed={killed}/{len(MUTANTS)} ({summary['kill_rate_pct']}%) | report={REPORT_OUT} ===")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    raise SystemExit(run_mutations())
