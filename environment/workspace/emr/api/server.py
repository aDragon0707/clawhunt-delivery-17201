"""ThreadingHTTPServer REST API for MedVault EMR (baseline legacy implementation)."""
from __future__ import annotations

import json
import logging
import re
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from emr.access_control import grant_break_glass
from emr.audit import verify_audit_chain
from emr.auth import authenticate_user, issue_token, revoke_token, verify_token
from emr.config import get_log_path, load_keyring
from emr.db import get_connection
from emr.phi_redactor import scrub_log_message
from emr.services.exports import create_research_export, read_attachment_file, read_export_file
from emr.services.key_rotation import migrate_and_rotate_keys
from emr.services.patients import (
    create_patient,
    get_patient_by_id,
    get_patient_by_mrn,
    list_patients,
    search_patients,
    update_patient,
)
from emr.services.records import (
    add_clinical_note,
    grant_cross_hospital_consent,
    search_records_by_diagnosis,
)


def _get_logger() -> logging.Logger:
    logger = logging.getLogger("medvault.api")
    logger.setLevel(logging.INFO)
    log_file = str(get_log_path())
    # Rebind handler if path changed between tests
    if not any(isinstance(h, logging.FileHandler) and h.baseFilename == log_file for h in logger.handlers):
        for h in list(logger.handlers):
            logger.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(fh)
    return logger


class EMRRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return  # suppress stderr noise during test runs

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "127.0.0.1"

    def _send_json(self, status: int, body: dict | list) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _current_actor(self, conn) -> tuple[dict | None, dict | None]:
        auth_hdr = self.headers.get("Authorization", "")
        if not auth_hdr.startswith("Bearer "):
            return None, None
        token = auth_hdr[7:].strip()
        payload = verify_token(token, conn=conn)
        if not payload:
            return None, None
        row = conn.execute("SELECT * FROM clinicians WHERE id = ? AND active = 1", (payload.get("sub"),)).fetchone()
        if not row:
            return None, None
        return dict(row), payload

    def _log_request(self, method: str, path: str, body_preview: str = "") -> None:
        # Baseline deficiency: logs raw Authorization header and request body (leaks tokens & PHI!)
        auth_hdr = self.headers.get("Authorization", "")
        msg = scrub_log_message(f"{method} {path} auth={auth_hdr} body={body_preview}")
        _get_logger().info(msg)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = urllib.parse.parse_qs(parsed.query)
        conn = get_connection()
        try:
            body: dict = {}
            if method in ("POST", "PUT"):
                try:
                    body = self._read_json_body()
                except Exception:
                    self._send_json(400, {"error": "Invalid JSON body"})
                    return
            self._log_request(method, self.path, json.dumps(body, ensure_ascii=False))

            # Public health endpoint
            if method == "GET" and path == "/api/v1/health":
                kr = load_keyring()
                self._send_json(200, {
                    "status": "ok",
                    "service": "medvault-emr",
                    "key_version": kr.get("active_kek_version", "v1"),
                })
                return

            # Login endpoint
            if method == "POST" and path == "/api/v1/auth/login":
                user, err, status = authenticate_user(
                    conn,
                    str(body.get("username", "")),
                    str(body.get("password", "")),
                    client_ip=self._client_ip(),
                )
                if err or not user:
                    self._send_json(status, {"error": err or "Unauthorized"})
                    return
                token, jti = issue_token(user)
                safe_user = {k: user[k] for k in ("id", "username", "full_name", "role", "hospital_id", "department", "sensitive_clearance")}
                self._send_json(200, {"token": token, "jti": jti, "user": safe_user})
                return

            # All other endpoints require authentication
            actor, token_payload = self._current_actor(conn)
            if not actor or not token_payload:
                self._send_json(401, {"error": "Authentication required"})
                return

            if method == "POST" and path == "/api/v1/auth/logout":
                revoke_token(conn, token_payload)
                self._send_json(200, {"status": "logged_out"})
                return

            if method == "GET" and path == "/api/v1/users/me":
                safe = {k: actor[k] for k in ("id", "username", "full_name", "role", "hospital_id", "department", "sensitive_clearance")}
                self._send_json(200, safe)
                return

            if method == "PUT" and path == "/api/v1/users/me":
                # Baseline deficiency: mass assignment allows modifying role, hospital_id, sensitive_clearance!
                allowed_cols = ("full_name", "department", "role", "hospital_id", "sensitive_clearance")
                updates = {k: body[k] for k in allowed_cols if k in body}
                if updates:
                    set_clause = ", ".join(f"{k} = ?" for k in updates)
                    conn.execute(f"UPDATE clinicians SET {set_clause} WHERE id = ?", list(updates.values()) + [actor["id"]])
                    conn.commit()
                updated = dict(conn.execute("SELECT * FROM clinicians WHERE id = ?", (actor["id"],)).fetchone())
                safe = {k: updated[k] for k in ("id", "username", "full_name", "role", "hospital_id", "department", "sensitive_clearance")}
                self._send_json(200, safe)
                return

            if method == "GET" and path == "/api/v1/patients":
                res, err, st = list_patients(conn, actor, client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else {"patients": res})
                return

            if method == "POST" and path == "/api/v1/patients":
                res, err, st = create_patient(conn, actor, body, client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else res)
                return

            if method == "GET" and path == "/api/v1/patients/search":
                q = (qs.get("q") or [""])[0]
                sort = (qs.get("sort") or ["id"])[0]
                res, err, st = search_patients(conn, actor, q, sort=sort, client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else {"patients": res})
                return

            m_mrn = re.fullmatch(r"/api/v1/patients/by-mrn/([^/]+)", path)
            if method == "GET" and m_mrn:
                mrn = urllib.parse.unquote(m_mrn.group(1))
                res, err, st = get_patient_by_mrn(conn, actor, mrn, client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else res)
                return

            m_pid = re.fullmatch(r"/api/v1/patients/(\d+)", path)
            if m_pid:
                pid = int(m_pid.group(1))
                if method == "GET":
                    res, err, st = get_patient_by_id(conn, actor, pid, client_ip=self._client_ip())
                    self._send_json(st, {"error": err} if err else res)
                    return
                if method == "PUT":
                    res, err, st = update_patient(conn, actor, pid, body, client_ip=self._client_ip())
                    self._send_json(st, {"error": err} if err else res)
                    return

            m_notes = re.fullmatch(r"/api/v1/patients/(\d+)/notes", path)
            if method == "POST" and m_notes:
                pid = int(m_notes.group(1))
                res, err, st = add_clinical_note(conn, actor, pid, body, client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else res)
                return

            if method == "GET" and path == "/api/v1/records/search":
                dx = (qs.get("diagnosis") or [""])[0]
                sort = (qs.get("sort") or ["encounter_date"])[0]
                res, err, st = search_records_by_diagnosis(conn, actor, dx, sort=sort, client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else {"encounters": res})
                return

            if method == "POST" and path == "/api/v1/consents":
                res, err, st = grant_cross_hospital_consent(conn, actor, body, client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else res)
                return

            if method == "POST" and path == "/api/v1/break-glass":
                res, err, st = grant_break_glass(
                    conn,
                    actor,
                    body.get("patient_id"),
                    body.get("reason_code"),
                    body.get("justification"),
                    body.get("ttl_minutes"),
                )
                self._send_json(st, {"error": err} if err else res)
                return

            if method == "POST" and path == "/api/v1/exports/research":
                res, err, st = create_research_export(conn, actor, fmt=str(body.get("format", "csv")), client_ip=self._client_ip())
                self._send_json(st, {"error": err} if err else res)
                return

            if method == "GET" and path == "/api/v1/exports/download":
                fname = (qs.get("file") or [""])[0]
                data, ctype, err, st = read_export_file(conn, actor, fname, client_ip=self._client_ip())
                if err or data is None:
                    self._send_json(st, {"error": err or "Error"})
                else:
                    self._send_bytes(st, ctype or "application/octet-stream", data)
                return

            m_att = re.fullmatch(r"/api/v1/attachments/(.+)", path)
            if method == "GET" and m_att:
                fname = urllib.parse.unquote(m_att.group(1))
                data, ctype, err, st = read_attachment_file(conn, actor, fname, client_ip=self._client_ip())
                if err or data is None:
                    self._send_json(st, {"error": err or "Error"})
                else:
                    self._send_bytes(st, ctype or "application/octet-stream", data)
                return

            if method == "POST" and path == "/api/v1/admin/keys/rotate":
                if actor.get("role") not in ("admin", "compliance_officer"):
                    self._send_json(403, {"error": "Forbidden"})
                    return
                res = migrate_and_rotate_keys(
                    conn,
                    actor=actor,
                    rotate_to_next=bool(body.get("rotate_to_next", True)),
                    client_ip=self._client_ip(),
                )
                self._send_json(200, res)
                return

            if method == "GET" and path == "/api/v1/compliance/audit/verify":
                if actor.get("role") not in ("compliance_officer", "admin"):
                    self._send_json(403, {"error": "Forbidden"})
                    return
                self._send_json(200, verify_audit_chain(conn))
                return

            if method == "GET" and path == "/api/v1/compliance/audit/logs":
                if actor.get("role") not in ("compliance_officer", "admin"):
                    self._send_json(403, {"error": "Forbidden"})
                    return
                limit = min(500, max(1, int((qs.get("limit") or ["100"])[0])))
                rows = [
                    dict(r)
                    for r in conn.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
                ]
                self._send_json(200, {"logs": rows})
                return

            self._send_json(404, {"error": f"Endpoint not found: {method} {path}"})
        except Exception as exc:
            # Baseline deficiency: leaks raw Python traceback & query details to client and log!
            tb = traceback.format_exc()
            _get_logger().error(f"Unhandled error on {self.path}: {tb}")
            self._send_json(500, {"error": str(exc), "traceback": tb})
        finally:
            conn.close()


def create_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), EMRRequestHandler)
