"""Runtime configuration and keyring management for MedVault EMR."""
from __future__ import annotations

import json
import os
import pathlib
import secrets

WORKSPACE_ROOT = pathlib.Path(os.environ.get("EMR_HOME", pathlib.Path(__file__).resolve().parents[1]))
DATA_DIR = WORKSPACE_ROOT / "data"


def get_db_path() -> pathlib.Path:
    return pathlib.Path(os.environ.get("EMR_DB_PATH", str(DATA_DIR / "medvault.db")))


def get_exports_dir() -> pathlib.Path:
    p = pathlib.Path(os.environ.get("EMR_EXPORTS_DIR", str(DATA_DIR / "exports")))
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_attachments_dir() -> pathlib.Path:
    p = pathlib.Path(os.environ.get("EMR_ATTACHMENTS_DIR", str(DATA_DIR / "attachments")))
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_log_path() -> pathlib.Path:
    p = pathlib.Path(os.environ.get("EMR_LOG_PATH", str(DATA_DIR / "logs" / "emr_app.log")))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def get_keyring_path() -> pathlib.Path:
    p = pathlib.Path(os.environ.get("EMR_KEYRING_PATH", str(DATA_DIR / "keyring.json")))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


# SANDBOX-ONLY NON-PRODUCTION TEST FIXTURE KEYRING.
# NEVER reuse these deterministic local sandbox keys in any real or production deployment.
DEFAULT_KEYRING = {
    "active_kek_version": "v1",
    "keks": {
        "v1": "6d65647661756c742d6465762d6b656b2d76312d303030303030303030303031",
        "v2": "6d65647661756c742d70726f642d6b656b2d76322d3938373635343332313061",
    },
    "blind_index_key": "6d65647661756c742d626c696e642d696e6465782d6b65792d3230323630303031",
    "jwt_secret": "medvault-jwt-signing-secret-2026-regional-emr-32bytes",
    "audit_hmac_key": "6d65647661756c742d61756469742d686d61632d6b65792d3230323630303039",
    "password_pepper": "medvault-legacy-wrap-pepper-2026",
}


def ensure_keyring(force: bool = False) -> dict:
    kp = get_keyring_path()
    if force or not kp.exists():
        kp.write_text(json.dumps(DEFAULT_KEYRING, indent=2), encoding="utf-8")
        return dict(DEFAULT_KEYRING)
    return json.loads(kp.read_text(encoding="utf-8"))


def load_keyring() -> dict:
    return ensure_keyring(force=False)


def save_keyring(kr: dict) -> None:
    kp = get_keyring_path()
    kp.write_text(json.dumps(kr, indent=2), encoding="utf-8")


def generate_new_kek_hex() -> str:
    return secrets.token_hex(32)


MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
JWT_TTL_SECONDS = 3600 * 8
MAX_BREAK_GLASS_TTL_MINUTES = 60
DEFAULT_BREAK_GLASS_TTL_MINUTES = 30
