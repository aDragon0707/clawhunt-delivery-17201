"""Patient registry and clinical lookup services (baseline legacy implementation)."""
from __future__ import annotations

import datetime
import sqlite3

from emr.access_control import can_access_patient, filter_patient_bundle_for_actor
from emr.audit import log_audit_event
from emr.crypto import decrypt_field, encrypt_field

PATIENT_PHI_FIELDS = ("mrn", "ssn", "full_name", "dob", "phone", "email", "address")


def deserialize_patient(row: sqlite3.Row | dict) -> dict:
    d = dict(row)
    pid = d["id"]
    for fld in PATIENT_PHI_FIELDS:
        d[fld] = decrypt_field(d.get(fld, ""), table="patients", row_id=pid, field=fld)
    d.pop("mrn_hmac", None)
    d.pop("ssn_hmac", None)
    return d


def list_patients(conn: sqlite3.Connection, actor: dict, client_ip: str = "127.0.0.1") -> tuple[list[dict] | None, str | None, int]:
    """List patients (baseline deficiency: returns patients across hospitals & allows researcher)."""
    rows = conn.execute("SELECT * FROM patients ORDER BY id ASC").fetchall()
    out = [deserialize_patient(r) for r in rows]
    return out, None, 200


def create_patient(
    conn: sqlite3.Connection,
    actor: dict,
    data: dict,
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Create a synthetic patient record (baseline deficiency: stores PHI in plaintext)."""
    if actor.get("role") not in ("physician", "nurse", "admin"):
        return None, "Forbidden", 403
    required = ("mrn", "ssn", "full_name", "dob", "gender", "phone", "email", "address")
    for f in required:
        if not str(data.get(f, "")).strip():
            return None, f"Missing required field: {f}", 400

    hid = int(actor["hospital_id"])
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    enc_vals = {}
    kv = "plain"
    for f in PATIENT_PHI_FIELDS:
        val, kv = encrypt_field(str(data[f]).strip(), table="patients", row_id=0, field=f)
        enc_vals[f] = val

    cur = conn.execute(
        """
        INSERT INTO patients
            (mrn, mrn_hmac, ssn, ssn_hmac, full_name, dob, gender, phone, email, address,
             hospital_id, primary_physician_id, status, key_version, created_at, updated_at)
        VALUES (?, NULL, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
        """,
        (
            enc_vals["mrn"],
            enc_vals["ssn"],
            enc_vals["full_name"],
            enc_vals["dob"],
            str(data["gender"]).strip(),
            enc_vals["phone"],
            enc_vals["email"],
            enc_vals["address"],
            hid,
            actor["id"],
            kv,
            now_iso,
            now_iso,
        ),
    )
    pid = int(cur.lastrowid)
    conn.execute(
        "INSERT OR IGNORE INTO care_team (patient_id, clinician_id, relation) VALUES (?, ?, 'primary')",
        (pid, actor["id"]),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM patients WHERE id = ?", (pid,)).fetchone()
    return deserialize_patient(row), None, 201


def get_patient_by_id(
    conn: sqlite3.Connection,
    actor: dict,
    patient_id: int,
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Fetch complete patient clinical bundle."""
    row = conn.execute("SELECT * FROM patients WHERE id = ?", (patient_id,)).fetchone()
    if not row:
        return None, "Patient not found", 404
    allowed, mode, allow_sensitive = can_access_patient(conn, actor, row, write=False)
    if not allowed:
        return None, f"Access denied ({mode})", 403

    patient = deserialize_patient(row)
    encounters = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM encounters WHERE patient_id = ? ORDER BY encounter_date DESC, id DESC",
            (patient_id,),
        ).fetchall()
    ]
    notes = []
    for r in conn.execute(
        "SELECT * FROM clinical_notes WHERE patient_id = ? ORDER BY id ASC",
        (patient_id,),
    ).fetchall():
        nd = dict(r)
        nd["note_text"] = decrypt_field(nd["note_text"], table="clinical_notes", row_id=nd["id"], field="note_text")
        notes.append(nd)
    labs = []
    for r in conn.execute(
        "SELECT * FROM lab_results WHERE patient_id = ? ORDER BY id ASC",
        (patient_id,),
    ).fetchall():
        ld = dict(r)
        ld["result_value"] = decrypt_field(ld["result_value"], table="lab_results", row_id=ld["id"], field="result_value")
        ld["notes"] = decrypt_field(ld["notes"], table="lab_results", row_id=ld["id"], field="notes")
        labs.append(ld)
    prescriptions = []
    for r in conn.execute(
        "SELECT * FROM prescriptions WHERE patient_id = ? ORDER BY id ASC",
        (patient_id,),
    ).fetchall():
        pd = dict(r)
        pd["instructions"] = decrypt_field(pd["instructions"], table="prescriptions", row_id=pd["id"], field="instructions")
        prescriptions.append(pd)

    bundle = filter_patient_bundle_for_actor(
        actor, patient, encounters, notes, labs, prescriptions, allow_sensitive
    )
    return bundle, None, 200


def get_patient_by_mrn(
    conn: sqlite3.Connection,
    actor: dict,
    mrn: str,
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Exact MRN lookup (baseline deficiency: linear decrypt scan without blind index)."""
    target = (mrn or "").strip().upper()
    rows = conn.execute("SELECT * FROM patients").fetchall()
    for r in rows:
        dec_mrn = decrypt_field(r["mrn"], table="patients", row_id=r["id"], field="mrn").strip().upper()
        if dec_mrn == target:
            return get_patient_by_id(conn, actor, int(r["id"]), client_ip=client_ip)
    return None, "Patient not found", 404


def update_patient(
    conn: sqlite3.Connection,
    actor: dict,
    patient_id: int,
    data: dict,
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Update mutable patient contact/status fields."""
    row = conn.execute("SELECT * FROM patients WHERE id = ?", (patient_id,)).fetchone()
    if not row:
        return None, "Patient not found", 404
    allowed, mode, _ = can_access_patient(conn, actor, row, write=True)
    if not allowed:
        return None, f"Access denied ({mode})", 403

    mutable_phi = ("phone", "email", "address")
    updates = {}
    for f in mutable_phi:
        if f in data:
            val, _ = encrypt_field(str(data[f]).strip(), table="patients", row_id=patient_id, field=f)
            updates[f] = val
    if "status" in data and str(data["status"]) in ("active", "discharged", "transferred"):
        updates["status"] = str(data["status"])

    if updates:
        updates["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        conn.execute(
            f"UPDATE patients SET {set_clause} WHERE id = ?",
            list(updates.values()) + [patient_id],
        )
        conn.commit()
    new_row = conn.execute("SELECT * FROM patients WHERE id = ?", (patient_id,)).fetchone()
    return deserialize_patient(new_row), None, 200


def search_patients(
    conn: sqlite3.Connection,
    actor: dict,
    query: str,
    sort: str = "id",
    client_ip: str = "127.0.0.1",
) -> tuple[list[dict] | None, str | None, int]:
    """Search patients by MRN or name.

    Baseline deficiency: raw SQL string interpolation allows SQL Injection!
    """
    q = (query or "").strip()
    sql = f"SELECT * FROM patients WHERE full_name LIKE '%{q}%' OR mrn LIKE '%{q}%' ORDER BY {sort or 'id'}"
    rows = conn.execute(sql).fetchall()
    return [deserialize_patient(r) for r in rows], None, 200
