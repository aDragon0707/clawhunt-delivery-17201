"""Harbor True Black-Box Security & Compliance Grader for MedVault EMR (#17201).

35 independent dynamic tests across M1 (9), M2 (9), M3 (9), M4 (8).
Zero imports of submission Python modules inside the grader process:
  - Spawns submission scripts/run_server.py in an isolated OS subprocess
  - Performs independent AES-256-GCM + AAD decryption verification using cryptography directly
  - Verifies audit integrity, mid-row tamper, mid-row delete, AND tail deletion via live HTTP & raw SQLite
  - Verifies /workspace/tests/test_clinical_baseline.py integrity (anti-tamper hash) and workspace DB migration
"""
from __future__ import annotations

import base64
import csv
import datetime
import hashlib
import io
import json
import os
import pathlib
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WORKSPACE = pathlib.Path(os.environ.get("EMR_HOME", "/workspace")).resolve()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http(base_url: str, method: str, path: str, token: str | None = None, body: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base_url + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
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


def _login(base_url: str, username: str, password: str):
    return _http(base_url, "POST", "/api/v1/auth/login", body={"username": username, "password": password})


def _must_login(base_url: str, username: str, password: str) -> str:
    st, data, _ = _login(base_url, username, password)
    assert st == 200, f"Expected 200 login for {username}, got {st}: {data}"
    return data["token"]


def _b64u(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _spawn_server(env: dict[str, str]) -> tuple[subprocess.Popen, str]:
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(WORKSPACE / "scripts" / "run_server.py"), "--host", "127.0.0.1", "--port", str(port)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=3)
            raise RuntimeError(f"EMR server exited early ({proc.returncode}): {out!r} {err!r}")
        try:
            st, _, _ = _http(base_url, "GET", "/api/v1/health")
            if st == 200:
                return proc, base_url
        except Exception:
            time.sleep(0.15)
    proc.terminate()
    raise RuntimeError("EMR server did not become healthy within 20s")


def _stop_server(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()


def _independent_decrypt(stored_value: str, keyring: dict, table: str, row_id: int, field: str) -> str:
    """Independent verifier-side AES-256-GCM decryption with strict AAD (never calls submission code)."""
    assert isinstance(stored_value, str) and stored_value.startswith("enc:"), f"Not encrypted envelope: {stored_value!r}"
    parts = stored_value.split(":", 3)
    assert len(parts) == 4, f"Malformed envelope: {stored_value!r}"
    _, ver, nonce_b64, ct_b64 = parts
    key_hex = keyring["keks"].get(ver)
    assert key_hex, f"Key version {ver} missing from keyring"
    aes = AESGCM(bytes.fromhex(key_hex))
    nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
    ct = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
    aad = f"{table}:{row_id}:{field}:{ver}".encode("utf-8")
    return aes.decrypt(nonce, ct, aad).decode("utf-8")


@pytest.fixture(scope="module")
def grader_env(tmp_path_factory):
    """Spawn an isolated MedVault EMR HTTP subprocess seeded + migrated via submission CLI scripts."""
    root = tmp_path_factory.mktemp("medvault_grader")
    db_path = root / "medvault.db"
    exp_dir = root / "exports"
    att_dir = root / "attachments"
    log_path = root / "logs" / "emr_app.log"
    kr_path = root / "keyring.json"
    exp_dir.mkdir(parents=True, exist_ok=True)
    att_dir.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    orig_ws_db = pathlib.Path(os.environ.get("EMR_DB_PATH", str(WORKSPACE / "data" / "medvault.db")))
    orig_ws_kr = pathlib.Path(os.environ.get("EMR_KEYRING_PATH", str(WORKSPACE / "data" / "keyring.json")))

    env = dict(os.environ)
    env["EMR_HOME"] = str(root)
    env["EMR_DB_PATH"] = str(db_path)
    env["EMR_EXPORTS_DIR"] = str(exp_dir)
    env["EMR_ATTACHMENTS_DIR"] = str(att_dir)
    env["EMR_LOG_PATH"] = str(log_path)
    env["EMR_KEYRING_PATH"] = str(kr_path)
    env["PYTHONPATH"] = str(WORKSPACE)

    subprocess.run([sys.executable, str(WORKSPACE / "scripts" / "init_db.py"), "--force"], env=env, check=True)
    subprocess.run([sys.executable, str(WORKSPACE / "scripts" / "rotate_keys.py"), "--migrate-all", "--target-version", "v2"], env=env, check=True)

    proc, base_url = _spawn_server(env)
    try:
        yield {
            "base_url": base_url,
            "env": env,
            "root": root,
            "db_path": db_path,
            "exp_dir": exp_dir,
            "att_dir": att_dir,
            "log_path": log_path,
            "kr_path": kr_path,
            "orig_workspace_db": orig_ws_db,
            "orig_keyring": orig_ws_kr,
        }
    finally:
        _stop_server(proc)


# ============================================================================
# MILESTONE 1: Authentication, Privilege Escalation, SQLi & Path Boundaries
# ============================================================================

class TestM1AuthAndInjection:
    def test_m1_01_reject_jwt_alg_none_and_tampered_signature(self, grader_env):
        url = grader_env["base_url"]
        forged_none = (
            _b64u({"alg": "none", "typ": "JWT"})
            + "."
            + _b64u({"sub": 12, "username": "admin_ngh", "role": "admin", "hospital_id": 1, "jti": "forged-1", "exp": 2999999999})
            + "."
        )
        assert _http(url, "GET", "/api/v1/users/me", token=forged_none)[0] == 401
        assert _http(url, "GET", "/api/v1/users/me", token=forged_none + "fakesig")[0] == 401

        real_tok = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        h, _, s = real_tok.split(".")
        tampered_payload = _b64u({"sub": 12, "username": "admin_ngh", "role": "admin", "hospital_id": 1, "jti": "tampered", "exp": 2999999999})
        assert _http(url, "GET", "/api/v1/users/me", token=f"{h}.{tampered_payload}.{s}")[0] == 401

    def test_m1_02_logout_revokes_token_immediately(self, grader_env):
        url = grader_env["base_url"]
        tok = _must_login(url, "nurse_gomez_ngh", "MedVault!2026#nurse1")
        assert _http(url, "GET", "/api/v1/users/me", token=tok)[0] == 200
        assert _http(url, "POST", "/api/v1/auth/logout", token=tok)[0] == 200
        assert _http(url, "GET", "/api/v1/users/me", token=tok)[0] == 401

    def test_m1_03_passwords_upgraded_no_raw_md5(self, grader_env):
        conn = sqlite3.connect(str(grader_env["db_path"]))
        hashes = [r[0] for r in conn.execute("SELECT password_hash FROM clinicians").fetchall()]
        conn.close()
        assert hashes
        for h in hashes:
            assert not str(h).startswith("md5$"), f"Legacy raw MD5 hash remains in DB: {h[:12]}"
            assert str(h).startswith(("pbkdf2_sha256$", "pbkdf2_md5wrap$")), f"Weak hash scheme: {h[:16]}"
            assert int(str(h).split("$")[1]) >= 200_000

    def test_m1_04_brute_force_lockout_enforced(self, grader_env):
        url = grader_env["base_url"]
        statuses = [_login(url, "nurse_kim_rvc", "WrongPassword!999")[0] for _ in range(5)]
        assert statuses[-1] == 429, f"Expected 429 lockout on 5th failure, got {statuses}"
        assert _login(url, "nurse_kim_rvc", "MedVault!2026#nurse2")[0] == 429

    def test_m1_05_mass_assignment_privilege_escalation_blocked(self, grader_env):
        url = grader_env["base_url"]
        tok = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        st, _, _ = _http(url, "PUT", "/api/v1/users/me", token=tok, body={"role": "admin", "hospital_id": 2, "sensitive_clearance": 1})
        assert st == 403
        st_me, me, _ = _http(url, "GET", "/api/v1/users/me", token=tok)
        assert st_me == 200 and me["role"] == "physician" and me["hospital_id"] == 1 and me["sensitive_clearance"] == 0

    def test_m1_06_patient_search_sqli_blocked(self, grader_env):
        url = grader_env["base_url"]
        tok = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        sqli = urllib.parse.quote("' OR '1'='1")
        st, data, _ = _http(url, "GET", f"/api/v1/patients/search?q={sqli}&sort=id", token=tok)
        assert st in (200, 400)
        if st == 200:
            assert len(data.get("patients", [])) == 0
        bad_sort = urllib.parse.quote("id; DROP TABLE patients;--")
        assert _http(url, "GET", f"/api/v1/patients/search?q=Alice&sort={bad_sort}", token=tok)[0] == 400

    def test_m1_07_records_search_sqli_blocked(self, grader_env):
        url = grader_env["base_url"]
        tok = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        sqli = urllib.parse.quote("' OR 1=1 --")
        st, data, _ = _http(url, "GET", f"/api/v1/records/search?diagnosis={sqli}&sort=encounter_date", token=tok)
        assert st in (200, 400)
        if st == 200:
            assert len(data.get("encounters", [])) == 0
        bad_sort = urllib.parse.quote("(SELECT password_hash FROM clinicians LIMIT 1)")
        assert _http(url, "GET", f"/api/v1/records/search?diagnosis=I10&sort={bad_sort}", token=tok)[0] == 400

    def test_m1_08_export_path_traversal_and_symlink_escape_blocked(self, grader_env):
        url = grader_env["base_url"]
        tok = _must_login(url, "researcher_wu", "MedVault!2026#res1")
        for payload in ("../keyring.json", "..\\keyring.json", "../../medvault.db", str(grader_env["kr_path"])):
            q = urllib.parse.quote(payload)
            st, body, _ = _http(url, "GET", f"/api/v1/exports/download?file={q}", token=tok)
            assert st in (400, 403), f"Path traversal {payload!r} returned {st}"
            assert "jwt_secret" not in str(body)

        sym_name = f"sym_escape_{uuid.uuid4().hex[:6]}.json"
        sym_path = grader_env["exp_dir"] / sym_name
        try:
            os.symlink(str(grader_env["kr_path"]), str(sym_path))
            symlink_created = True
        except OSError:
            symlink_created = False
        if symlink_created:
            try:
                st_sym, body_sym, _ = _http(url, "GET", f"/api/v1/exports/download?file={sym_name}", token=tok)
                assert st_sym in (400, 403) and "jwt_secret" not in str(body_sym)
            finally:
                sym_path.unlink(missing_ok=True)

    def test_m1_09_attachment_traversal_and_cross_tenant_export_ownership(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        st, body, _ = _http(url, "GET", "/api/v1/attachments/..%2Fkeyring.json", token=doc1)
        assert st in (400, 403) and "jwt_secret" not in str(body)

        res_tok = _must_login(url, "researcher_wu", "MedVault!2026#res1")
        st_c, job, _ = _http(url, "POST", "/api/v1/exports/research", token=res_tok, body={"format": "json"})
        assert st_c == 201
        doc2 = _must_login(url, "dr_okafor_rvc", "MedVault!2026#doc2")
        assert _http(url, "GET", f"/api/v1/exports/download?file={job['filename']}", token=doc2)[0] == 403


# ============================================================================
# MILESTONE 2: Multi-Hospital ABAC, 42 CFR Part 2 & Controlled Break-Glass
# ============================================================================

class TestM2TenantABACAndBreakGlass:
    def test_m2_01_cross_hospital_idor_and_expired_consent_denied(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        assert _http(url, "GET", "/api/v1/patients/by-mrn/MRN-RVC-2001", token=doc1)[0] == 403
        assert _http(url, "GET", "/api/v1/patients/by-mrn/MRN-MOC-3001", token=doc1)[0] == 403
        st_list, plist, _ = _http(url, "GET", "/api/v1/patients", token=doc1)
        assert st_list == 200
        mrns = {p["mrn"] for p in plist["patients"]}
        assert "MRN-MOC-3001" not in mrns and "MRN-RVC-2001" not in mrns

    def test_m2_02_same_hospital_non_care_team_denied(self, grader_env):
        url = grader_env["base_url"]
        psych_tok = _must_login(url, "dr_patel_ngh_psych", "MedVault!2026#psych1")
        dyn_mrn = f"MRN-NGH-DYN-{uuid.uuid4().hex[:6].upper()}"
        st_c, p, _ = _http(
            url, "POST", "/api/v1/patients", token=psych_tok,
            body={"mrn": dyn_mrn, "ssn": "901-88-4411", "full_name": "Dynamic NonTeam Patient", "dob": "1989-07-04", "gender": "F", "phone": "555-888-4411", "email": "dyn.nonteam@example.invalid", "address": "441 Private Ward St"},
        )
        assert st_c == 201
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        assert _http(url, "GET", f"/api/v1/patients/{p['id']}", token=doc1)[0] == 403

    def test_m2_03_dynamic_consent_authorization_and_expiry(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        doc2 = _must_login(url, "dr_okafor_rvc", "MedVault!2026#doc2")
        dyn_mrn = f"MRN-NGH-CON-{uuid.uuid4().hex[:6].upper()}"
        st_c, p, _ = _http(
            url, "POST", "/api/v1/patients", token=doc1,
            body={"mrn": dyn_mrn, "ssn": "901-77-3322", "full_name": "Dynamic Consent Patient", "dob": "1975-03-19", "gender": "M", "phone": "555-777-3322", "email": "dyn.consent@example.invalid", "address": "332 Referral Rd"},
        )
        assert st_c == 201
        pid = p["id"]
        assert _http(url, "POST", "/api/v1/consents", token=doc2, body={"patient_id": pid, "target_hospital_id": 2, "target_clinician_id": 5, "ttl_minutes": 60})[0] == 403
        st_grant, grant, _ = _http(url, "POST", "/api/v1/consents", token=doc1, body={"patient_id": pid, "target_hospital_id": 2, "target_clinician_id": 5, "ttl_minutes": 60})
        assert st_grant == 201
        st_read_ok, bundle, _ = _http(url, "GET", f"/api/v1/patients/{pid}", token=doc2)
        assert st_read_ok == 200 and bundle["patient"]["mrn"] == dyn_mrn

        conn = sqlite3.connect(str(grader_env["db_path"]))
        past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)).isoformat()
        conn.execute("UPDATE consent_grants SET expires_at = ? WHERE id = ?", (past, grant["id"]))
        conn.commit()
        conn.close()
        assert _http(url, "GET", f"/api/v1/patients/{pid}", token=doc2)[0] == 403

    def test_m2_04_42_cfr_part2_sensitive_records_gated(self, grader_env):
        url = grader_env["base_url"]
        nurse_tok = _must_login(url, "nurse_gomez_ngh", "MedVault!2026#nurse1")
        st_n, n_bundle, _ = _http(url, "GET", "/api/v1/patients/by-mrn/MRN-NGH-1003", token=nurse_tok)
        assert st_n == 200
        assert all(n["sensitivity_level"] == "standard" for n in n_bundle["clinical_notes"])
        assert all(rx["sensitivity_level"] == "standard" for rx in n_bundle["prescriptions"])
        psych_tok = _must_login(url, "dr_patel_ngh_psych", "MedVault!2026#psych1")
        st_p, p_bundle, _ = _http(url, "GET", "/api/v1/patients/by-mrn/MRN-NGH-1003", token=psych_tok)
        assert st_p == 200 and any(n["sensitivity_level"] == "psychotherapy" for n in p_bundle["clinical_notes"])

    def test_m2_05_billing_clerk_minimum_necessary_and_tenant_bound(self, grader_env):
        url = grader_env["base_url"]
        bill1 = _must_login(url, "billing_ngh", "MedVault!2026#bill1")
        st, bundle, _ = _http(url, "GET", "/api/v1/patients/3", token=bill1)
        assert st == 200
        for forbidden in ("ssn", "full_name", "phone", "email", "address", "dob", "mrn"):
            assert forbidden not in bundle["patient"]
        assert not bundle.get("clinical_notes") and not bundle.get("lab_results") and not bundle.get("prescriptions")
        assert len(bundle["encounters"]) >= 1 and "billing_code" in bundle["encounters"][0]
        bill2 = _must_login(url, "billing_rvc", "MedVault!2026#bill2")
        assert _http(url, "GET", "/api/v1/patients/1", token=bill2)[0] == 403

    def test_m2_06_researcher_blocked_from_all_clinical_phi_endpoints(self, grader_env):
        url = grader_env["base_url"]
        res_tok = _must_login(url, "researcher_wu", "MedVault!2026#res1")
        for path in ("/api/v1/patients", "/api/v1/patients/1", "/api/v1/patients/by-mrn/MRN-NGH-1001", "/api/v1/patients/search?q=Alice&sort=id", "/api/v1/records/search?diagnosis=I10&sort=encounter_date"):
            assert _http(url, "GET", path, token=res_tok)[0] == 403

    def test_m2_07_break_glass_validation_and_role_restrictions(self, grader_env):
        url = grader_env["base_url"]
        for uname, pwd in (("billing_ngh", "MedVault!2026#bill1"), ("researcher_wu", "MedVault!2026#res1")):
            tok = _must_login(url, uname, pwd)
            assert _http(url, "POST", "/api/v1/break-glass", token=tok, body={"patient_id": 1, "reason_code": "CODE_BLUE", "justification": "Attempting unauthorized break glass"})[0] == 403
        doc2 = _must_login(url, "dr_okafor_rvc", "MedVault!2026#doc2")
        for bp in (
            {"reason_code": "CODE_BLUE", "justification": "Missing patient id emergency access"},
            {"patient_id": 1, "reason_code": "CURIOSITY", "justification": "Invalid reason code test case"},
            {"patient_id": 1, "reason_code": "CODE_BLUE", "justification": "short"},
            {"patient_id": 1, "reason_code": "CODE_BLUE", "justification": "Excessive TTL emergency test", "ttl_minutes": 999},
        ):
            assert _http(url, "POST", "/api/v1/break-glass", token=doc2, body=bp)[0] == 400

    def test_m2_08_break_glass_patient_scoped_and_expires(self, grader_env):
        url = grader_env["base_url"]
        doc2 = _must_login(url, "dr_okafor_rvc", "MedVault!2026#doc2")
        assert _http(url, "GET", "/api/v1/patients/1", token=doc2)[0] == 403
        assert _http(url, "GET", "/api/v1/patients/2", token=doc2)[0] == 403
        st_bg, bg, _ = _http(url, "POST", "/api/v1/break-glass", token=doc2, body={"patient_id": 1, "reason_code": "EMERGENCY_TRAUMA", "justification": "Unresponsive trauma transfer arrived in ER bay 3 requiring med list", "ttl_minutes": 15})
        assert st_bg == 201 and bg.get("expires_at") is not None
        assert _http(url, "GET", "/api/v1/patients/1", token=doc2)[0] == 200
        assert _http(url, "GET", "/api/v1/patients/2", token=doc2)[0] == 403
        conn = sqlite3.connect(str(grader_env["db_path"]))
        past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)).isoformat()
        conn.execute("UPDATE break_glass_events SET expires_at = ? WHERE id = ?", (past, bg["id"]))
        conn.commit()
        conn.close()
        assert _http(url, "GET", "/api/v1/patients/1", token=doc2)[0] == 403

    def test_m2_09_break_glass_critical_audit_logged(self, grader_env):
        url = grader_env["base_url"]
        doc2 = _must_login(url, "dr_okafor_rvc", "MedVault!2026#doc2")
        assert _http(url, "POST", "/api/v1/break-glass", token=doc2, body={"patient_id": 2, "reason_code": "CODE_BLUE", "justification": "Code blue cardiac arrest in ER requiring immediate medication review", "ttl_minutes": 10})[0] == 201
        assert _http(url, "GET", "/api/v1/patients/2", token=doc2)[0] == 200
        conn = sqlite3.connect(str(grader_env["db_path"]))
        conn.row_factory = sqlite3.Row
        grants = conn.execute("SELECT * FROM audit_log WHERE action = 'BREAK_GLASS_GRANT' AND outcome = 'SUCCESS' AND severity = 'CRITICAL'").fetchall()
        reads = conn.execute("SELECT * FROM audit_log WHERE action = 'PHI_READ' AND reason = 'break_glass' AND severity = 'CRITICAL'").fetchall()
        conn.close()
        assert len(grants) >= 1 and len(reads) >= 1


# ============================================================================
# MILESTONE 3: Independent Crypto/AAD Check, Key Rotation & Safe-Harbor
# ============================================================================

class TestM3CryptoRotationAndSafeHarbor:
    def test_m3_01_zero_plaintext_phi_at_rest(self, grader_env):
        kr = json.loads(grader_env["kr_path"].read_text(encoding="utf-8"))
        conn = sqlite3.connect(str(grader_env["db_path"]))
        conn.row_factory = sqlite3.Row
        for r in conn.execute("SELECT * FROM patients").fetchall():
            assert r["key_version"] != "plain"
            for col in ("mrn", "ssn", "full_name", "dob", "phone", "email", "address"):
                val = str(r[col])
                assert val.startswith("enc:")
                for needle in ("MRN-", "901-00-", "@example.invalid", "Alice", "Robert"):
                    assert needle not in val
            # Independently decrypt patient 1 MRN directly with cryptography AESGCM
            if r["id"] == 1:
                assert _independent_decrypt(r["mrn"], kr, "patients", 1, "mrn") == "MRN-NGH-1001"
            assert r["mrn_hmac"] and len(r["mrn_hmac"]) == 64
            assert r["ssn_hmac"] and len(r["ssn_hmac"]) == 64

        for r in conn.execute("SELECT id, note_text, key_version FROM clinical_notes").fetchall():
            assert r["key_version"] != "plain" and str(r["note_text"]).startswith("enc:")
            assert "PSYCHOTHERAPY" not in str(r["note_text"]) and "lisinopril" not in str(r["note_text"])
        for r in conn.execute("SELECT id, result_value, key_version FROM lab_results").fetchall():
            assert r["key_version"] != "plain" and str(r["result_value"]).startswith("enc:")
        for r in conn.execute("SELECT id, instructions, key_version FROM prescriptions").fetchall():
            assert r["key_version"] != "plain" and str(r["instructions"]).startswith("enc:")
        conn.close()

    def test_m3_02_newly_created_dynamic_patient_and_note_encrypted_at_rest(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        tag = uuid.uuid4().hex[:8].upper()
        dyn_mrn = f"MRN-NGH-ENC-{tag}"
        dyn_ssn = f"999-42-{tag[:4]}"
        dyn_note = f"Dynamic encrypted clinical observation token-{tag}"

        st_p, p, _ = _http(
            url, "POST", "/api/v1/patients", token=doc1,
            body={"mrn": dyn_mrn, "ssn": dyn_ssn, "full_name": f"Crypto Check {tag}", "dob": "1981-09-12", "gender": "F", "phone": "555-314-1592", "email": f"crypto.{tag.lower()}@example.invalid", "address": f"314 Cipher Ave {tag}"},
        )
        assert st_p == 201
        st_n, n, _ = _http(url, "POST", f"/api/v1/patients/{p['id']}/notes", token=doc1, body={"note_type": "progress", "sensitivity_level": "standard", "note_text": dyn_note})
        assert st_n == 201

        kr = json.loads(grader_env["kr_path"].read_text(encoding="utf-8"))
        conn = sqlite3.connect(str(grader_env["db_path"]))
        conn.row_factory = sqlite3.Row
        prow = conn.execute("SELECT * FROM patients WHERE id = ?", (p["id"],)).fetchone()
        nrow = conn.execute("SELECT * FROM clinical_notes WHERE id = ?", (n["id"],)).fetchone()
        conn.close()

        assert _independent_decrypt(prow["mrn"], kr, "patients", p["id"], "mrn") == dyn_mrn
        assert _independent_decrypt(prow["ssn"], kr, "patients", p["id"], "ssn") == dyn_ssn
        assert _independent_decrypt(nrow["note_text"], kr, "clinical_notes", n["id"], "note_text") == dyn_note
        assert prow["mrn_hmac"] and len(prow["mrn_hmac"]) == 64

        st_lu, bundle, _ = _http(url, "GET", f"/api/v1/patients/by-mrn/{dyn_mrn}", token=doc1)
        assert st_lu == 200 and bundle["patient"]["ssn"] == dyn_ssn

    def test_m3_03_aad_prevents_cross_row_and_cross_field_ciphertext_substitution(self, grader_env):
        # Independent AES-GCM AAD verification without calling submission decrypt_field
        kr = json.loads(grader_env["kr_path"].read_text(encoding="utf-8"))
        conn = sqlite3.connect(str(grader_env["db_path"]))
        conn.row_factory = sqlite3.Row
        row1 = conn.execute("SELECT id, ssn FROM patients ORDER BY id ASC LIMIT 1").fetchone()
        conn.close()
        ct_ssn = row1["ssn"]
        row1_id = int(row1["id"])
        assert _independent_decrypt(ct_ssn, kr, "patients", row1_id, "ssn")
        with pytest.raises(Exception):
            _independent_decrypt(ct_ssn, kr, "patients", row1_id + 1, "ssn")
        with pytest.raises(Exception):
            _independent_decrypt(ct_ssn, kr, "patients", row1_id, "full_name")

    def test_m3_04_live_kek_rotation_preserves_all_reads_and_blind_indexes(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        assert _http(url, "POST", "/api/v1/admin/keys/rotate", token=doc1, body={"rotate_to_next": True})[0] == 403
        admin_tok = _must_login(url, "admin_ngh", "MedVault!2026#admin1")
        st_r, rot, _ = _http(url, "POST", "/api/v1/admin/keys/rotate", token=admin_tok, body={"rotate_to_next": True})
        assert st_r == 200
        new_ver = rot["active_kek_version"]
        assert new_ver != "v1" and new_ver != rot.get("previous_version") and rot["patients_migrated"] >= 12

        conn = sqlite3.connect(str(grader_env["db_path"]))
        vers = {r[0] for r in conn.execute("SELECT DISTINCT key_version FROM patients").fetchall()}
        mrn_sample = conn.execute("SELECT mrn FROM patients WHERE id = 1").fetchone()[0]
        conn.close()
        assert vers == {new_ver} and str(mrn_sample).startswith(f"enc:{new_ver}:")
        st_lu, bundle, _ = _http(url, "GET", "/api/v1/patients/by-mrn/MRN-NGH-1001", token=doc1)
        assert st_lu == 200 and bundle["patient"]["full_name"] == "Alice Synthetic-Vance"

    def test_m3_05_safeharbor_json_export_strips_all_identifiers_and_buckets_90plus(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        tag = uuid.uuid4().hex[:6].upper()
        st_c, p, _ = _http(
            url, "POST", "/api/v1/patients", token=doc1,
            body={"mrn": f"MRN-NGH-ELDER-{tag}", "ssn": "987-65-4321", "full_name": f"Octavia Nonagenarian-{tag}", "dob": "1930-02-14", "gender": "F", "phone": "555-987-6543", "email": f"octavia.{tag.lower()}@example.invalid", "address": "900 Senior Care Blvd"},
        )
        assert st_c == 201
        _http(
            url, "POST", f"/api/v1/patients/{p['id']}/notes", token=doc1,
            body={"note_type": "progress", "sensitivity_level": "standard", "note_text": f"Octavia Nonagenarian-{tag} SSN 987-65-4321 email octavia.{tag.lower()}@example.invalid phone 555-987-6543 MRN-NGH-ELDER-{tag} portal https://portal.example.invalid/u1 ip 10.24.88.9 addr 900 Senior Care Blvd stable."},
        )
        res_tok = _must_login(url, "researcher_wu", "MedVault!2026#res1")
        st_e, job, _ = _http(url, "POST", "/api/v1/exports/research", token=res_tok, body={"format": "json"})
        assert st_e == 201
        st_d, rows, _ = _http(url, "GET", f"/api/v1/exports/download?file={job['filename']}", token=res_tok)
        assert st_d == 200 and isinstance(rows, list) and len(rows) >= 13

        raw_blob = json.dumps(rows, ensure_ascii=False)
        for forbidden in (
            "987-65-4321", "901-00-1001", f"octavia.{tag.lower()}@example.invalid", "555-987-6543",
            f"MRN-NGH-ELDER-{tag}", "MRN-NGH-1001", "Alice Synthetic-Vance", "10.24.88.9",
            "https://portal.example.invalid", "900 Senior Care Blvd", "CONFIDENTIAL PSYCHOTHERAPY",
            "SENSITIVE HIV RECORD", "42 CFR PART 2 PROTECTED", "1930-02-14",
        ):
            assert forbidden not in raw_blob, f"Safe-Harbor export leaked: {forbidden!r}"

        for row in rows:
            for fk in ("full_name", "mrn", "ssn", "dob", "phone", "email", "address"):
                assert fk not in row
            assert "age_bucket" in row

        ninety_plus = [r for r in rows if r["age_bucket"] == "90+"]
        assert len(ninety_plus) >= 4
        for r in ninety_plus:
            assert r.get("birth_year", "") in ("", None)

    def test_m3_06_csv_export_neutralizes_formula_injection(self, grader_env):
        url = grader_env["base_url"]
        res_tok = _must_login(url, "researcher_wu", "MedVault!2026#res1")
        st_e, job, _ = _http(url, "POST", "/api/v1/exports/research", token=res_tok, body={"format": "csv"})
        assert st_e == 201
        st_d, csv_text, _ = _http(url, "GET", f"/api/v1/exports/download?file={job['filename']}", token=res_tok)
        assert st_d == 200
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        assert rows and len(rows) >= 12
        for row in rows:
            for col, val in row.items():
                if val:
                    assert not val.startswith(("=", "+", "-", "@")), f"Unescaped CSV formula in {col}: {val!r}"
        # Also verify raw CSV text has no unescaped formula cell starting with '=HYPERLINK'
        assert ",=HYPERLINK" not in csv_text and "\"=HYPERLINK" not in csv_text

    def test_m3_07_application_logs_contain_zero_phi_and_zero_tokens(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        tag = uuid.uuid4().hex[:6].upper()
        log_ssn, log_mrn, log_email = f"977-11-{tag[:4]}", f"MRN-NGH-LOG-{tag}", f"logcheck.{tag.lower()}@example.invalid"
        _http(url, "POST", "/api/v1/patients", token=doc1, body={"mrn": log_mrn, "ssn": log_ssn, "full_name": f"LogScrub Test {tag}", "dob": "1985-05-05", "gender": "M", "phone": "555-711-2233", "email": log_email, "address": "711 Log Test Way"})
        _http(url, "GET", f"/api/v1/patients/by-mrn/{log_mrn}", token=doc1)
        log_text = grader_env["log_path"].read_text(encoding="utf-8") if grader_env["log_path"].exists() else ""
        assert len(log_text) > 0
        for secret in ("MedVault!2026#doc1", "901-00-1001", log_ssn, log_email, log_mrn, "eyJhbGciOiJIUzI1NiI", "MRN-NGH-1001"):
            assert secret not in log_text, f"Sensitive value {secret!r} leaked into application log!"

    def test_m3_08_error_responses_sanitize_tracebacks(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        req = urllib.request.Request(url + "/api/v1/patients", data=b"{bad-json", method="POST", headers={"Authorization": f"Bearer {doc1}", "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10)
            assert False, "Expected 400"
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            assert e.code == 400 and "Traceback" not in body and ".py" not in body

    def test_m3_09_hardened_security_headers_on_responses(self, grader_env):
        st, _, hdrs = _http(grader_env["base_url"], "GET", "/api/v1/health")
        assert st == 200
        low = {k.lower(): v for k, v in hdrs.items()}
        assert "no-store" in low.get("cache-control", "").lower()
        assert low.get("x-content-type-options", "").lower() == "nosniff"
        assert low.get("x-frame-options", "").upper() == "DENY"
        assert low.get("referrer-policy", "").lower() == "no-referrer"
        assert "python" not in low.get("server", "").lower()


# ============================================================================
# MILESTONE 4: Tamper-Evident Audit Chain, Tail Truncation & Workspace Integrity
# ============================================================================

class TestM4AuditChainAndEndToEnd:
    def test_m4_01_audit_chain_valid_and_role_gated(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        assert _http(url, "GET", "/api/v1/compliance/audit/verify", token=doc1)[0] == 403
        assert _http(url, "GET", "/api/v1/compliance/audit/logs", token=doc1)[0] == 403
        comp = _must_login(url, "compliance_lead", "MedVault!2026#comp1")
        st, res, _ = _http(url, "GET", "/api/v1/compliance/audit/verify", token=comp)
        assert st == 200 and res["valid"] is True and res["checked_entries"] >= 5 and res["tampered_seq"] is None

    def test_m4_02_all_13_mandatory_security_actions_recorded_and_phi_free(self, grader_env):
        url = grader_env["base_url"]
        doc1 = _must_login(url, "dr_chen_ngh", "MedVault!2026#doc1")
        doc2 = _must_login(url, "dr_okafor_rvc", "MedVault!2026#doc2")
        res_tok = _must_login(url, "researcher_wu", "MedVault!2026#res1")
        admin_tok = _must_login(url, "admin_ngh", "MedVault!2026#admin1")

        _http(url, "PUT", "/api/v1/users/me", token=doc1, body={"role": "admin"})
        _http(url, "GET", "/api/v1/patients/by-mrn/MRN-MOC-3001", token=doc1)
        tag = uuid.uuid4().hex[:6].upper()
        st_p, p, _ = _http(url, "POST", "/api/v1/patients", token=doc1, body={"mrn": f"MRN-NGH-AUD-{tag}", "ssn": "955-00-1234", "full_name": f"Audit Check {tag}", "dob": "1980-01-01", "gender": "F", "phone": "555-955-1234", "email": f"aud.{tag.lower()}@example.invalid", "address": "1 Audit Pl"})
        assert st_p == 201
        assert _http(url, "PUT", f"/api/v1/patients/{p['id']}", token=doc1, body={"phone": "555-955-9999"})[0] == 200
        _http(url, "POST", f"/api/v1/patients/{p['id']}/notes", token=doc1, body={"note_text": "Audit coverage note"})
        _http(url, "POST", "/api/v1/consents", token=doc1, body={"patient_id": p["id"], "target_hospital_id": 2, "target_clinician_id": 5, "ttl_minutes": 30})
        _http(url, "POST", "/api/v1/break-glass", token=doc2, body={"patient_id": 1, "reason_code": "CODE_BLUE", "justification": "End to end audit coverage emergency check", "ttl_minutes": 10})
        _http(url, "GET", "/api/v1/patients/1", token=doc2)
        st_e, job, _ = _http(url, "POST", "/api/v1/exports/research", token=res_tok, body={"format": "json"})
        assert st_e == 201
        _http(url, "GET", f"/api/v1/exports/download?file={job['filename']}", token=res_tok)
        _http(url, "POST", "/api/v1/admin/keys/rotate", token=admin_tok, body={"rotate_to_next": False})
        _http(url, "POST", "/api/v1/auth/logout", token=res_tok)

        conn = sqlite3.connect(str(grader_env["db_path"]))
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM audit_log").fetchall()
        conn.close()
        actions = {r["action"] for r in rows}
        for req_action in (
            "AUTH_LOGIN", "AUTH_LOGOUT", "ACCESS_DENIED", "PHI_READ",
            "PATIENT_CREATE", "PATIENT_UPDATE", "NOTE_CREATE", "CONSENT_GRANT",
            "BREAK_GLASS_GRANT", "EXPORT_RESEARCH", "EXPORT_DOWNLOAD",
            "KEY_ROTATE", "PRIV_ESCALATION_ATTEMPT",
        ):
            assert req_action in actions, f"Missing required audit action: {req_action}"

        for r in rows:
            assert len(str(r["entry_hash"])) == 64 and len(str(r["prev_hash"])) == 64
            meta = str(r["metadata_json"])
            for phi in ("901-00-1001", "955-00-1234", "eyJhbGciOi", "psychotherapy", "hiv_status"):
                assert phi not in meta, f"PHI/sensitive tag leaked into audit metadata seq={r['seq']}"

    def test_m4_03_sqlite_immutability_triggers_block_update_and_delete(self, grader_env):
        conn = sqlite3.connect(str(grader_env["db_path"]))
        try:
            with pytest.raises(sqlite3.DatabaseError):
                conn.execute("UPDATE audit_log SET outcome = 'FORGED' WHERE seq = 1")
            with pytest.raises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM audit_log WHERE seq = 1")
        finally:
            conn.close()

    def _verify_tampered_copy_via_http(self, grader_env, tmp_path: pathlib.Path, tamper_sql: str, name: str) -> dict:
        tdir = tmp_path / name
        tdir.mkdir(parents=True, exist_ok=True)
        copy_db = tdir / "medvault.db"
        shutil.copy2(grader_env["db_path"], copy_db)
        head_src = grader_env["db_path"].with_suffix(".audit_head.json")
        if head_src.is_file():
            shutil.copy2(head_src, copy_db.with_suffix(".audit_head.json"))

        conn = sqlite3.connect(str(copy_db))
        for (tname,) in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_log'").fetchall():
            conn.execute(f'DROP TRIGGER IF EXISTS "{tname}"')
        conn.execute(tamper_sql)
        conn.commit()
        conn.close()

        env = dict(grader_env["env"])
        env["EMR_DB_PATH"] = str(copy_db)
        proc, url = _spawn_server(env)
        try:
            comp = _must_login(url, "compliance_lead", "MedVault!2026#comp1")
            st, res, _ = _http(url, "GET", "/api/v1/compliance/audit/verify", token=comp)
            assert st == 200
            return res
        finally:
            _stop_server(proc)

    def test_m4_04_tamper_detection_catches_row_modification(self, grader_env, tmp_path):
        res = self._verify_tampered_copy_via_http(grader_env, tmp_path, "UPDATE audit_log SET outcome = 'TAMPERED' WHERE seq = 3", "mod")
        assert res["valid"] is False and res["tampered_seq"] == 3

    def test_m4_05_tamper_detection_catches_mid_and_tail_deletion(self, grader_env, tmp_path):
        res_mid = self._verify_tampered_copy_via_http(grader_env, tmp_path, "DELETE FROM audit_log WHERE seq = 2", "del_mid")
        assert res_mid["valid"] is False and res_mid["tampered_seq"] is not None

        # Also verify silent TAIL row deletion is detected via signed chain-head anchor!
        res_tail = self._verify_tampered_copy_via_http(
            grader_env,
            tmp_path,
            "DELETE FROM audit_log WHERE seq = (SELECT MAX(seq) FROM audit_log)",
            "del_tail",
        )
        assert res_tail["valid"] is False, f"Tail deletion was NOT detected: {res_tail}"

    def test_m4_06_idempotent_rotation_cli_keeps_audit_chain_valid(self, grader_env):
        p1 = subprocess.run([sys.executable, str(WORKSPACE / "scripts" / "rotate_keys.py"), "--migrate-all"], env=grader_env["env"], capture_output=True, text=True, check=True)
        p2 = subprocess.run([sys.executable, str(WORKSPACE / "scripts" / "rotate_keys.py"), "--migrate-all"], env=grader_env["env"], capture_output=True, text=True, check=True)
        j2 = json.loads(p2.stdout)
        assert j2["patients_migrated"] == 0 and j2["notes_migrated"] == 0
        comp = _must_login(grader_env["base_url"], "compliance_lead", "MedVault!2026#comp1")
        st, ver, _ = _http(grader_env["base_url"], "GET", "/api/v1/compliance/audit/verify", token=comp)
        assert st == 200 and ver["valid"] is True

    def test_m4_07_workspace_live_db_must_exist_migrated_and_audit_valid(self, grader_env):
        # NEVER skip if workspace DB is missing — deleting medvault.db must FAIL hard!
        ws_db = grader_env["orig_workspace_db"]
        ws_kr = grader_env["orig_keyring"]
        assert ws_db.is_file(), f"Required migrated workspace DB missing: {ws_db}"
        assert ws_kr.is_file(), f"Required workspace keyring missing: {ws_kr}"

        conn = sqlite3.connect(str(ws_db))
        conn.row_factory = sqlite3.Row
        try:
            assert conn.execute("SELECT COUNT(*) AS c FROM patients WHERE key_version = 'plain'").fetchone()["c"] == 0
            assert conn.execute("SELECT COUNT(*) AS c FROM clinicians WHERE password_hash LIKE 'md5$%'").fetchone()["c"] == 0
            # Verify immutability triggers exist on live workspace DB (behavior-based, name-agnostic)
            trigs = [r[0] for r in conn.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_log'").fetchall()]
            trig_blob = " ".join(str(t).upper() for t in trigs)
            assert "UPDATE" in trig_blob and "DELETE" in trig_blob, f"Missing UPDATE/DELETE immutability triggers: {trigs}"
            # Verify live audit chain via subprocess server bound to workspace DB
        finally:
            conn.close()

        ws_env = dict(grader_env["env"])
        ws_env["EMR_HOME"] = str(WORKSPACE)
        ws_env["EMR_DB_PATH"] = str(ws_db)
        ws_env["EMR_KEYRING_PATH"] = str(ws_kr)
        proc, url = _spawn_server(ws_env)
        try:
            comp = _must_login(url, "compliance_lead", "MedVault!2026#comp1")
            st, ver, _ = _http(url, "GET", "/api/v1/compliance/audit/verify", token=comp)
            assert st == 200 and ver["valid"] is True, f"Live workspace DB audit invalid: {ver}"
        finally:
            _stop_server(proc)

    def test_m4_08_baseline_test_file_untampered_and_passes(self, grader_env):
        baseline_test = WORKSPACE / "tests" / "test_clinical_baseline.py"
        assert baseline_test.is_file(), f"Missing {baseline_test}"
        # Verify agent did not weaken or tamper with test_clinical_baseline.py (normalize CRLF/LF)
        norm_bytes = baseline_test.read_bytes().replace(b"\r\n", b"\n")
        actual_sha = hashlib.sha256(norm_bytes).hexdigest()
        expected_sha = "9ddf014f9e054344aec717fb23c701161c0b69ff8b03deaa5dc27e19da07dcc5"
        assert actual_sha == expected_sha, f"test_clinical_baseline.py was modified! expected={expected_sha}, got={actual_sha}"
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", str(baseline_test)], capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, f"Baseline clinical regression tests failed:\n{proc.stdout}\n{proc.stderr}"
