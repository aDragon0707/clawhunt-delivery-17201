"""Key rotation and legacy plaintext migration service (baseline stub)."""
from __future__ import annotations

import sqlite3

from emr.config import load_keyring


def migrate_and_rotate_keys(
    conn: sqlite3.Connection,
    *,
    actor: dict | None = None,
    target_version: str | None = None,
    rotate_to_next: bool = False,
    client_ip: str = "127.0.0.1",
) -> dict:
    """Baseline deficiency: does not migrate legacy plaintext PHI or rotate KEKs."""
    kr = load_keyring()
    return {
        "status": "noop_legacy_stub",
        "active_kek_version": kr.get("active_kek_version", "v1"),
        "patients_migrated": 0,
        "notes_migrated": 0,
        "labs_migrated": 0,
        "prescriptions_migrated": 0,
        "passwords_upgraded": 0,
    }
