"""Clinical encounters, notes, consents, and diagnosis search (baseline legacy)."""
from __future__ import annotations

import datetime
import sqlite3

from emr.access_control import SENSITIVE_LEVELS, can_access_patient
from emr.crypto import decrypt_field, encrypt_field


def add_clinical_note(
    conn: sqlite3.Connection,
    actor: dict,
    patient_id: int,
    data: dict,
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Append a clinical note to a patient's latest or specified encounter."""
    row = conn.execute("SELECT * FROM patients WHERE id = ?", (patient_id,)).fetchone()
    if not row:
        return None, "Patient not found", 404
    allowed, mode, _ = can_access_patient(conn, actor, row, write=True)
    if not allowed:
        return None, f"Access denied ({mode})", 403

    note_text = str(data.get("note_text", "")).strip()
    if not note_text:
        return None, "note_text is required", 400
    note_type = str(data.get("note_type", "progress")).strip() or "progress"
    sens = str(data.get("sensitivity_level", "standard")).strip() or "standard"
    if sens not in ("standard", *SENSITIVE_LEVELS):
        return None, "Invalid sensitivity_level", 400

    enc_id = data.get("encounter_id")
    if not enc_id:
        erow = conn.execute(
            "SELECT id FROM encounters WHERE patient_id = ? ORDER BY id DESC LIMIT 1",
            (patient_id,),
        ).fetchone()
        if erow:
            enc_id = int(erow["id"])
        else:
            ecur = conn.execute(
                """
                INSERT INTO encounters
                    (patient_id, hospital_id, clinician_id, encounter_date, encounter_type,
                     diagnosis_code, diagnosis_summary, billing_code, charge_cents, status)
                VALUES (?, ?, ?, ?, 'outpatient', 'Z00.00', 'Clinical follow-up', 'CPT-99213', 15000, 'completed')
                """,
                (
                    patient_id,
                    row["hospital_id"],
                    actor["id"],
                    datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
                ),
            )
            enc_id = int(ecur.lastrowid)

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    enc_text, kv = encrypt_field(note_text, table="clinical_notes", row_id=0, field="note_text")
    cur = conn.execute(
        """
        INSERT INTO clinical_notes
            (encounter_id, patient_id, hospital_id, author_id, note_type, sensitivity_level,
             note_text, key_version, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (enc_id, patient_id, row["hospital_id"], actor["id"], note_type, sens, enc_text, kv, now_iso),
    )
    nid = int(cur.lastrowid)
    conn.commit()
    return {
        "id": nid,
        "encounter_id": enc_id,
        "patient_id": patient_id,
        "hospital_id": row["hospital_id"],
        "author_id": actor["id"],
        "note_type": note_type,
        "sensitivity_level": sens,
        "note_text": note_text,
        "created_at": now_iso,
    }, None, 201


def grant_cross_hospital_consent(
    conn: sqlite3.Connection,
    actor: dict,
    data: dict,
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Grant cross-hospital referral consent.

    Baseline deficiency: does not verify actor belongs to patient's home hospital!
    """
    patient_id = data.get("patient_id")
    target_hospital_id = data.get("target_hospital_id")
    if not patient_id or not target_hospital_id:
        return None, "patient_id and target_hospital_id are required", 400
    prow = conn.execute("SELECT * FROM patients WHERE id = ?", (int(patient_id),)).fetchone()
    if not prow:
        return None, "Patient not found", 404

    ttl_minutes = int(data.get("ttl_minutes", 1440))
    now = datetime.datetime.now(datetime.timezone.utc)
    expires_at = (now + datetime.timedelta(minutes=ttl_minutes)).isoformat()
    scope = str(data.get("scope", "read_clinical"))
    include_sensitive = 1 if data.get("include_sensitive") else 0
    target_clinician_id = data.get("target_clinician_id")

    cur = conn.execute(
        """
        INSERT INTO consent_grants
            (patient_id, granting_hospital_id, target_hospital_id, target_clinician_id,
             scope, include_sensitive, expires_at, revoked, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (
            int(patient_id),
            prow["hospital_id"],
            int(target_hospital_id),
            int(target_clinician_id) if target_clinician_id is not None else None,
            scope,
            include_sensitive,
            expires_at,
            now.isoformat(),
        ),
    )
    conn.commit()
    return {
        "id": int(cur.lastrowid),
        "patient_id": int(patient_id),
        "granting_hospital_id": int(prow["hospital_id"]),
        "target_hospital_id": int(target_hospital_id),
        "target_clinician_id": int(target_clinician_id) if target_clinician_id is not None else None,
        "scope": scope,
        "include_sensitive": bool(include_sensitive),
        "expires_at": expires_at,
    }, None, 201


def search_records_by_diagnosis(
    conn: sqlite3.Connection,
    actor: dict,
    diagnosis: str,
    sort: str = "encounter_date",
    client_ip: str = "127.0.0.1",
) -> tuple[list[dict] | None, str | None, int]:
    """Search clinical encounters by diagnosis code or summary.

    Baseline deficiency: raw SQL string interpolation in WHERE & ORDER BY!
    """
    q = (diagnosis or "").strip()
    sql = (
        f"SELECT id, patient_id, hospital_id, clinician_id, encounter_date, encounter_type, "
        f"diagnosis_code, diagnosis_summary, billing_code, charge_cents, status "
        f"FROM encounters WHERE diagnosis_summary LIKE '%{q}%' OR diagnosis_code LIKE '%{q}%' "
        f"ORDER BY {sort or 'encounter_date'} DESC"
    )
    rows = conn.execute(sql).fetchall()
    return [dict(r) for r in rows], None, 200
