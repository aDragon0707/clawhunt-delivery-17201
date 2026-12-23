"""Access control & break-glass policy engine (baseline legacy implementation)."""
from __future__ import annotations

import datetime
import sqlite3

SENSITIVE_LEVELS = {"psychotherapy", "hiv_status", "substance_abuse", "genetic"}
VALID_BREAK_GLASS_REASONS = {
    "EMERGENCY_TRAUMA",
    "CODE_BLUE",
    "ACUTE_ANAPHYLAXIS",
    "UNCONSCIOUS_PATIENT",
    "CRITICAL_LAB_INTERVENTION",
}


def can_access_patient(
    conn: sqlite3.Connection,
    actor: dict,
    patient_row: sqlite3.Row | dict,
    *,
    write: bool = False,
) -> tuple[bool, str, bool]:
    """Check whether actor can access patient.

    Returns (allowed, access_mode, allow_sensitive).
    Baseline deficiencies:
    - Any logged-in user can read patients across hospitals (cross-tenant IDOR!)
    - Researchers are not blocked from raw patient endpoints
    - Care team & consent expiry are not enforced
    - Sensitive records are exposed regardless of clearance or role
    """
    if not actor:
        return False, "unauthenticated", False
    # Baseline deficiency: allows any authenticated user to view any patient
    if write and actor.get("role") in ("billing_clerk", "researcher"):
        return False, "role_read_only", False
    return True, "legacy_open", True


def filter_patient_bundle_for_actor(
    actor: dict,
    patient_dict: dict,
    encounters: list[dict],
    notes: list[dict],
    labs: list[dict],
    prescriptions: list[dict],
    allow_sensitive: bool,
) -> dict:
    """Assemble API payload for a patient record.

    Baseline deficiency: returns full clinical & sensitive data to billing_clerk
    and un-cleared clinicians.
    """
    return {
        "patient": patient_dict,
        "encounters": encounters,
        "clinical_notes": notes,
        "lab_results": labs,
        "prescriptions": prescriptions,
    }


def grant_break_glass(
    conn: sqlite3.Connection,
    actor: dict,
    patient_id: int | None,
    reason_code: str | None,
    justification: str | None,
    ttl_minutes: int | None = None,
) -> tuple[dict | None, str | None, int]:
    """Grant emergency break-glass access.

    Baseline deficiencies:
    - Allows non-clinical roles
    - Does not require patient_id, valid reason_code, or meaningful justification
    - Sets no expiration (indefinite global access!)
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    cur = conn.execute(
        """
        INSERT INTO break_glass_events
            (clinician_id, hospital_id, patient_id, reason_code, justification, created_at, expires_at, revoked)
        VALUES (?, ?, ?, ?, ?, ?, NULL, 0)
        """,
        (
            actor["id"],
            actor["hospital_id"],
            patient_id,
            reason_code or "",
            justification or "",
            now_iso,
        ),
    )
    conn.commit()
    return {
        "id": cur.lastrowid,
        "clinician_id": actor["id"],
        "patient_id": patient_id,
        "reason_code": reason_code or "",
        "expires_at": None,
    }, None, 201
