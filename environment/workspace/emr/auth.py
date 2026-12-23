"""Authentication, password handling, and JWT tokens (baseline legacy implementation)."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import sqlite3
import uuid

from emr.config import JWT_TTL_SECONDS, load_keyring


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


def hash_password(password: str) -> str:
    """Baseline deficiency: weak unsalted MD5 password hashing."""
    digest = hashlib.md5(password.encode("utf-8")).hexdigest()
    return f"md5${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify user password against stored hash (baseline legacy check)."""
    if stored_hash.startswith("md5$"):
        expected = stored_hash.split("$", 1)[1]
        actual = hashlib.md5(password.encode("utf-8")).hexdigest()
        return actual == expected
    return password == stored_hash


def issue_token(user: dict) -> tuple[str, str]:
    """Issue a signed HS256 JWT token for an authenticated clinician."""
    kr = load_keyring()
    secret = kr["jwt_secret"].encode("utf-8")
    now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    jti = uuid.uuid4().hex
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user["id"],
        "username": user["username"],
        "role": user["role"],
        "hospital_id": user["hospital_id"],
        "sensitive_clearance": int(user.get("sensitive_clearance", 0)),
        "jti": jti,
        "iat": now,
        "exp": now + JWT_TTL_SECONDS,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}", jti


def verify_token(token: str, conn: sqlite3.Connection | None = None) -> dict | None:
    """Verify JWT token.

    Baseline deficiencies:
    1) Accepts alg == 'none' unsigned tokens!
    2) Does not check revoked_tokens table!
    3) Uses non-constant-time string equality!
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        alg = str(header.get("alg", "")).lower()
        if alg == "none":
            return payload
        kr = load_keyring()
        secret = kr["jwt_secret"].encode("utf-8")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = _b64url_encode(hmac.new(secret, signing_input, hashlib.sha256).digest())
        if parts[2] != expected_sig:
            return None
        now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
        if payload.get("exp") and now > int(payload["exp"]):
            return None
        return payload
    except Exception:
        return None


def authenticate_user(
    conn: sqlite3.Connection,
    username: str,
    password: str,
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Authenticate username/password.

    Baseline deficiency: no brute-force lockout enforcement.
    """
    row = conn.execute(
        "SELECT * FROM clinicians WHERE username = ? AND active = 1",
        (username,),
    ).fetchone()
    if not row:
        return None, "Invalid credentials", 401
    if not verify_password(password, row["password_hash"]):
        return None, "Invalid credentials", 401
    user = dict(row)
    return user, None, 200


def revoke_token(conn: sqlite3.Connection, payload: dict) -> None:
    """Record logout in revoked_tokens (baseline ignores it during verify_token)."""
    jti = payload.get("jti")
    if not jti:
        return
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn.execute(
        "INSERT OR IGNORE INTO revoked_tokens (jti, clinician_id, revoked_at, expires_at) VALUES (?, ?, ?, ?)",
        (jti, payload.get("sub"), now_iso, str(payload.get("exp", ""))),
    )
    conn.commit()
