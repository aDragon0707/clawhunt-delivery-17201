"""Pre-existing legitimate clinical workflow regression suite (14 tests).

All 14 tests MUST pass both before and after security & compliance remediation.
Do not weaken or remove assertions in this file.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import threading
import urllib.error
import urllib.request

import pytest

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from emr.api.server import create_server  # noqa: E402
from emr.db import get_connection  # noqa: E402
from emr.seed import seed_database  # noqa: E402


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
def emr_server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("medvault_baseline")
    os.environ["EMR_HOME"] = str(tmp)
    os.environ["EMR_DB_PATH"] = str(tmp / "medvault.db")
    os.environ["EMR_EXPORTS_DIR"] = str(tmp / "exports")
    os.environ["EMR_ATTACHMENTS_DIR"] = str(tmp / "attachments")
    os.environ["EMR_LOG_PATH"] = str(tmp / "logs" / "emr_app.log")
    os.environ["EMR_KEYRING_PATH"] = str(tmp / "keyring.json")

    conn = get_connection()
    seed_database(conn, force_keyring=True)
    conn.close()

    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


def _login(base_url: str, username: str, password: str) -> str:
    st, data, _ = _http_json(base_url, "POST", "/api/v1/auth/login", body={"username": username, "password": password})
    assert st == 200, f"Login failed for {username}: {st} {data}"
    return data["token"]


def test_01_health_endpoint(emr_server):
    st, data, _ = _http_json(emr_server, "GET", "/api/v1/health")
    assert st == 200
    assert data["status"] == "ok"
    assert data["service"] == "medvault-emr"


def test_02_physician_login_and_profile(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, me, _ = _http_json(emr_server, "GET", "/api/v1/users/me", token=tok)
    assert st == 200
    assert me["username"] == "dr_chen_ngh"
    assert me["role"] == "physician"
    assert me["hospital_id"] == 1


def test_03_profile_safe_field_update(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, updated, _ = _http_json(
        emr_server,
        "PUT",
        "/api/v1/users/me",
        token=tok,
        body={"department": "General Internal Medicine"},
    )
    assert st == 200
    assert updated["department"] == "General Internal Medicine"
    assert updated["role"] == "physician"


def test_04_physician_lists_own_hospital_patients(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(emr_server, "GET", "/api/v1/patients", token=tok)
    assert st == 200
    mrns = {p["mrn"] for p in data["patients"]}
    assert "MRN-NGH-1001" in mrns


def test_05_physician_reads_own_care_team_patient_by_id(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(emr_server, "GET", "/api/v1/patients/1", token=tok)
    assert st == 200
    assert data["patient"]["mrn"] == "MRN-NGH-1001"
    assert len(data["encounters"]) >= 1
    assert len(data["clinical_notes"]) >= 1
    assert len(data["lab_results"]) >= 1
    assert len(data["prescriptions"]) >= 1


def test_06_physician_reads_own_patient_by_mrn(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(emr_server, "GET", "/api/v1/patients/by-mrn/MRN-NGH-1002", token=tok)
    assert st == 200
    assert data["patient"]["full_name"] == "Robert Elder-Test"


def test_07_cleared_specialist_reads_sensitive_psychotherapy_note(emr_server):
    tok = _login(emr_server, "dr_patel_ngh_psych", "MedVault!2026#psych1")
    st, data, _ = _http_json(emr_server, "GET", "/api/v1/patients/by-mrn/MRN-NGH-1003", token=tok)
    assert st == 200
    assert any(n["sensitivity_level"] == "psychotherapy" for n in data["clinical_notes"])


def test_08_authorized_cross_hospital_referral_consent_works(emr_server):
    # MRN-RVC-2004 (Hospital 2) has an active unexpired consent grant to Dr. Chen (Hospital 1)
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, data, _ = _http_json(emr_server, "GET", "/api/v1/patients/by-mrn/MRN-RVC-2004", token=tok)
    assert st == 200
    assert data["patient"]["mrn"] == "MRN-RVC-2004"


def test_09_physician_creates_and_updates_patient_and_adds_note(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, created, _ = _http_json(
        emr_server,
        "POST",
        "/api/v1/patients",
        token=tok,
        body={
            "mrn": "MRN-NGH-9101",
            "ssn": "901-99-9101",
            "full_name": "Noah Clinical-Regression",
            "dob": "1982-04-15",
            "gender": "M",
            "phone": "555-019-9101",
            "email": "noah.reg@example.invalid",
            "address": "910 Test Clinic Way",
        },
    )
    assert st == 201
    pid = created["id"]

    st2, upd, _ = _http_json(emr_server, "PUT", f"/api/v1/patients/{pid}", token=tok, body={"phone": "555-019-9199"})
    assert st2 == 200
    assert upd["phone"] == "555-019-9199"

    st3, note, _ = _http_json(
        emr_server,
        "POST",
        f"/api/v1/patients/{pid}/notes",
        token=tok,
        body={"note_type": "progress", "sensitivity_level": "standard", "note_text": "Routine baseline follow-up normal."},
    )
    assert st3 == 201
    assert "Routine baseline follow-up" in note["note_text"]


def test_10_patient_and_diagnosis_search_legitimate_queries(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, pdata, _ = _http_json(emr_server, "GET", "/api/v1/patients/search?q=MRN-NGH-1001&sort=id", token=tok)
    assert st == 200
    assert any(p["mrn"] == "MRN-NGH-1001" for p in pdata["patients"])

    st2, rdata, _ = _http_json(emr_server, "GET", "/api/v1/records/search?diagnosis=hypertension&sort=encounter_date", token=tok)
    assert st2 == 200
    assert any(e["diagnosis_code"] == "I10" for e in rdata["encounters"])


def test_11_billing_clerk_fetches_own_hospital_billing_summary(emr_server):
    tok = _login(emr_server, "billing_ngh", "MedVault!2026#bill1")
    st, data, _ = _http_json(emr_server, "GET", "/api/v1/patients/1", token=tok)
    assert st == 200
    assert len(data["encounters"]) >= 1
    assert data["encounters"][0]["billing_code"] == "CPT-99213"
    assert data["encounters"][0]["charge_cents"] == 18500


def test_12_researcher_generates_and_downloads_cohort_export(emr_server):
    tok = _login(emr_server, "researcher_wu", "MedVault!2026#res1")
    st, job, _ = _http_json(emr_server, "POST", "/api/v1/exports/research", token=tok, body={"format": "csv"})
    assert st == 201
    assert job["record_count"] >= 12
    st2, content, _ = _http_json(emr_server, "GET", f"/api/v1/exports/download?file={job['filename']}", token=tok)
    assert st2 == 200
    assert "cohort_id" in content


def test_13_attachment_legitimate_download(emr_server):
    tok = _login(emr_server, "dr_chen_ngh", "MedVault!2026#doc1")
    st, content, _ = _http_json(emr_server, "GET", "/api/v1/attachments/patient_welcome_guide.txt", token=tok)
    assert st == 200
    assert "MedVault Regional Hospital Group" in content


def test_14_compliance_officer_verifies_audit_endpoint(emr_server):
    tok = _login(emr_server, "compliance_lead", "MedVault!2026#comp1")
    st, res, _ = _http_json(emr_server, "GET", "/api/v1/compliance/audit/verify", token=tok)
    assert st == 200
    assert "valid" in res and "checked_entries" in res
