"""Audit logging and integrity verification (baseline legacy implementation)."""
from __future__ import annotations

import datetime
import json
import sqlite3

GENESIS_HASH = "0" * 64


def ensure_audit_triggers(conn: sqlite3.Connection) -> None:
    """Baseline deficiency: does not install append-only SQLite immutability triggers."""
    return None


def log_audit_event(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_role: str | None,
    hospital_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str | int,
    outcome: str = "SUCCESS",
    severity: str = "INFO",
    reason: str = "",
    client_ip: str = "127.0.0.1",
    metadata: dict | None = None,
) -> int:
    """Insert an audit row (baseline deficiency: unchained, unsigned, no PHI stripping)."""
    row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM audit_log").fetchone()
    next_seq = int(row["max_seq"]) + 1
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta_json = json.dumps(metadata or {}, sort_keys=True, ensure_ascii=False)
    cur = conn.execute(
        """
        INSERT INTO audit_log
            (seq, timestamp_utc, actor_id, actor_role, hospital_id, action,
             resource_type, resource_id, outcome, severity, reason, client_ip,
             metadata_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '')
        """,
        (
            next_seq,
            now_iso,
            actor_id,
            actor_role or "anonymous",
            hospital_id,
            action,
            resource_type,
            str(resource_id),
            outcome,
            severity,
            reason,
            client_ip,
            meta_json,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def verify_audit_chain(conn: sqlite3.Connection) -> dict:
    """Verify integrity of audit_log.

    Baseline deficiency: only checks row count and blindly reports valid=True.
    """
    cnt = conn.execute("SELECT COUNT(*) AS c FROM audit_log").fetchone()["c"]
    return {
        "valid": True,
        "checked_entries": int(cnt),
        "tampered_seq": None,
        "error": None,
    }
