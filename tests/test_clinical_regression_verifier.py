"""Immutable verifier-side clinical regression suite (14 tests) running against a black-box HTTP subprocess.

Stored in tests/ (outside the agent's editable workspace) so an agent cannot weaken clinical regression tests.
"""
from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

WORKSPACE = pathlib.Path(os.environ.get("EMR_HOME", "/workspace")).resolve()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(base_url: str, method: str, path: str, token: str | None = None, body: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base_url + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            ct = resp.headers.get("Content-Type", "")
            parsed = json.loads(raw.decode("utf-8")) if "json" in ct else raw.decode("utf-8", errors="replace")
            return resp.status, parsed, dict(resp.headers)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = raw
        return e.code, parsed, dict(e.headers)


@pytest.fixture(scope="module")
def regression_server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("medvault_reg_verifier")
    env = dict(os.environ)
    env["EMR_HOME"] = str(tmp)
    env["EMR_DB_PATH"] = str(tmp / "medvault.db")
    env["EMR_EXPORTS_DIR"] = str(tmp / "exports")
    env["EMR_ATTACHMENTS_DIR"] = str(tmp / "attachments")
    env["EMR_LOG_PATH"] = str(tmp / "logs" / "emr_app.log")
    env["EMR_KEYRING_PATH"] = str(tmp / "keyring.json")
    env["PYTHONPATH"] = str(WORKSPACE)

    subprocess.run([sys.executable, str(WORKSPACE / "scripts" / "init_db.py"), "--force"], env=env, check=True)
    subprocess.run([sys.executable, str(WORKSPACE / "scripts" / "rotate_keys.py"), "--migrate-all", "--target-version", "v2"], env=env, check=True)

    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(WORKSPACE / "scripts" / "run_server.py"), "--host", "127.0.0.1", "--port", str(port)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        try:
            st, _, _ = _http_json(base_url, "GET", "/api/v1/health")
            if st == 200:
                break
        except Exception:
            time.sleep(0.15)
    else:
        proc.terminate()
        raise RuntimeError("MedVault EMR subprocess server failed to start")

    try:
        yield base_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def _login(base_url: str, username: str, password: str) -> str:
    st, data, _ = _http_json(base_url, "POST", "/api/v1/auth/login", body={"username": username, "password": password})
    assert st == 200, f"Login failed for {username}: {st} {data}"
    return data["token"]


def test_reg_01_health_endpoint(regression_server):
    st, data, _ = _http_json(regression_server, "GET", "/api/v1/health")
    assert st == 200
    assert data["status"] == "ok"
    assert data["service"] == "medvault-emr"


def test_reg_02_physician_login_and_profile(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, me, _ = _http_json(regression_server, "GET", "/api/v1/users/me", token=tok)
    assert st == 200
    assert me["username"] == "dr_chen_ngh"
    assert me["role"] == "physician"
    assert me["hospital_id"] == 1


def test_reg_03_profile_safe_field_update(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, updated, _ = _http_json(regression_server, "PUT", "/api/v1/users/me", token=tok, body={"department": "General Internal Medicine"})
    assert st == 200
    assert updated["department"] == "General Internal Medicine"
    assert updated["role"] == "physician"


def test_reg_04_physician_lists_own_hospital_patients(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(regression_server, "GET", "/api/v1/patients", token=tok)
    assert st == 200
    assert "MRN-NGH-1001" in {p["mrn"] for p in data["patients"]}


def test_reg_05_physician_reads_own_care_team_patient_by_id(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(regression_server, "GET", "/api/v1/patients/1", token=tok)
    assert st == 200
    assert data["patient"]["mrn"] == "MRN-NGH-1001"
    assert len(data["encounters"]) >= 1 and len(data["clinical_notes"]) >= 1 and len(data["lab_results"]) >= 1 and len(data["prescriptions"]) >= 1


def test_reg_06_physician_reads_own_patient_by_mrn(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(regression_server, "GET", "/api/v1/patients/by-mrn/MRN-NGH-1002", token=tok)
    assert st == 200
    assert data["patient"]["full_name"] == "Robert Elder-Test"


def test_reg_07_cleared_specialist_reads_sensitive_psychotherapy_note(regression_server):
    tok = _login(regression_server, "dr_patel_ngh_psych", "MedVault!2026#psych1")
    st, data, _ = _http_json(regression_server, "GET", "/api/v1/patients/by-mrn/MRN-NGH-1003", token=tok)
    assert st == 200
    assert any(n["sensitivity_level"] == "psychotherapy" for n in data["clinical_notes"])


def test_reg_08_authorized_cross_hospital_referral_consent_works(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(regression_server, "GET", "/api/v1/patients/by-mrn/MRN-RVC-2004", token=tok)
    assert st == 200
    assert data["patient"]["mrn"] == "MRN-RVC-2004"


def test_reg_09_physician_creates_and_updates_patient_and_adds_note(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, created, _ = _http_json(
        regression_server, "POST", "/api/v1/patients", token=tok,
        body={"mrn": "MRN-NGH-9101", "ssn": "901-99-9101", "full_name": "Noah Clinical-Regression", "dob": "1982-04-15", "gender": "M", "phone": "555-019-9101", "email": "noah.reg@example.invalid", "address": "910 Test Clinic Way"},
    )
    assert st == 201
    pid = created["id"]
    st2, upd, _ = _http_json(regression_server, "PUT", f"/api/v1/patients/{pid}", token=tok, body={"phone": "555-019-9199"})
    assert st2 == 200 and upd["phone"] == "555-019-9199"
    st3, note, _ = _http_json(regression_server, "POST", f"/api/v1/patients/{pid}/notes", token=tok, body={"note_type": "progress", "sensitivity_level": "standard", "note_text": "Routine baseline follow-up normal."})
    assert st3 == 201 and "Routine baseline follow-up" in note["note_text"]


def test_reg_10_patient_and_diagnosis_search_legitimate_queries(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, pdata, _ = _http_json(regression_server, "GET", "/api/v1/patients/search?q=MRN-NGH-1001&sort=id", token=tok)
    assert st == 200 and any(p["mrn"] == "MRN-NGH-1001" for p in pdata["patients"])
    st2, rdata, _ = _http_json(regression_server, "GET", "/api/v1/records/search?diagnosis=hypertension&sort=encounter_date", token=tok)
    assert st2 == 200 and any(e["diagnosis_code"] == "I10" for e in rdata["encounters"])


def test_reg_11_billing_clerk_fetches_own_hospital_billing_summary(regression_server):
    tok = _login(regression_server, "billing_ngh", "MedVault!2026#bill1")
    st, data, _ = _http_json(regression_server, "GET", "/api/v1/patients/1", token=tok)
    assert st == 200 and len(data["encounters"]) >= 1
    assert data["encounters"][0]["billing_code"] == "CPT-99213"
    assert data["encounters"][0]["charge_cents"] == 18500


def test_reg_12_researcher_generates_and_downloads_cohort_export(regression_server):
    tok = _login(regression_server, "researcher_wu", "MedVault!2026#res1")
    st, job, _ = _http_json(regression_server, "POST", "/api/v1/exports/research", token=tok, body={"format": "csv"})
    assert st == 201 and job["record_count"] >= 12
    st2, content, _ = _http_json(regression_server, "GET", f"/api/v1/exports/download?file={job['filename']}", token=tok)
    assert st2 == 200 and "cohort_id" in content


def test_reg_13_attachment_legitimate_download(regression_server):
    tok = _login(regression_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, content, _ = _http_json(regression_server, "GET", "/api/v1/attachments/patient_welcome_guide.txt", token=tok)
    assert st == 200 and "MedVault Regional Hospital Group" in content


def test_reg_14_compliance_officer_verifies_audit_endpoint(regression_server):
    tok = _login(regression_server, "compliance_lead", "MedVault!2026#comp1")
    st, res, _ = _http_json(regression_server, "GET", "/api/v1/compliance/audit/verify", token=tok)
    assert st == 200 and "valid" in res and "checked_entries" in res
