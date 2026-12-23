"""Research cohort exports and clinical attachment retrieval (baseline legacy)."""
from __future__ import annotations

import csv
import datetime
import io
import json
import os
import sqlite3
import uuid

from emr.config import get_attachments_dir, get_exports_dir
from emr.crypto import decrypt_field
from emr.phi_redactor import deidentify_patient_for_research, sanitize_csv_cell
from emr.services.patients import deserialize_patient


def create_research_export(
    conn: sqlite3.Connection,
    actor: dict,
    fmt: str = "csv",
    client_ip: str = "127.0.0.1",
) -> tuple[dict | None, str | None, int]:
    """Generate a research cohort export file (CSV or JSON)."""
    if actor.get("role") not in ("researcher", "compliance_officer", "admin"):
        return None, "Forbidden", 403
    fmt_norm = (fmt or "csv").strip().lower()
    if fmt_norm not in ("csv", "json"):
        return None, "Unsupported format (use csv or json)", 400

    patients = [deserialize_patient(r) for r in conn.execute("SELECT * FROM patients ORDER BY id ASC").fetchall()]
    cohort = []
    for p in patients:
        encs = [dict(r) for r in conn.execute("SELECT * FROM encounters WHERE patient_id = ?", (p["id"],)).fetchall()]
        notes = []
        for nr in conn.execute("SELECT * FROM clinical_notes WHERE patient_id = ?", (p["id"],)).fetchall():
            nd = dict(nr)
            nd["note_text"] = decrypt_field(nd["note_text"], table="clinical_notes", row_id=nd["id"], field="note_text")
            notes.append(nd)
        cohort.append(deidentify_patient_for_research(p, encs, notes))

    exports_dir = get_exports_dir()
    fname = f"research_cohort_{uuid.uuid4().hex[:12]}.{fmt_norm}"
    fpath = exports_dir / fname

    if fmt_norm == "json":
        fpath.write_text(json.dumps(cohort, indent=2, ensure_ascii=False), encoding="utf-8")
    else:
        buf = io.StringIO()
        if cohort:
            fieldnames = list(cohort[0].keys())
            writer = csv.DictWriter(buf, fieldnames=fieldnames)
            writer.writeheader()
            for row in cohort:
                writer.writerow({k: sanitize_csv_cell(v) for k, v in row.items()})
        fpath.write_text(buf.getvalue(), encoding="utf-8")

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    cur = conn.execute(
        """
        INSERT INTO export_jobs (requested_by, hospital_id, export_type, status, filename, record_count, created_at)
        VALUES (?, ?, ?, 'completed', ?, ?, ?)
        """,
        (actor["id"], actor["hospital_id"], f"research_cohort_{fmt_norm}", fname, len(cohort), now_iso),
    )
    conn.commit()
    return {
        "job_id": int(cur.lastrowid),
        "filename": fname,
        "format": fmt_norm,
        "record_count": len(cohort),
        "status": "completed",
    }, None, 201


def read_export_file(
    conn: sqlite3.Connection,
    actor: dict,
    filename: str,
    client_ip: str = "127.0.0.1",
) -> tuple[bytes | None, str | None, str | None, int]:
    """Read an export artifact.

    Baseline deficiency: vulnerable to ../ path traversal and symlink escape,
    and does not check export_jobs requester/tenant ownership!
    """
    if not filename:
        return None, None, "file parameter required", 400
    target = os.path.join(str(get_exports_dir()), filename)
    if not os.path.isfile(target):
        return None, None, "File not found", 404
    with open(target, "rb") as fh:
        data = fh.read()
    ctype = "application/json" if filename.endswith(".json") else "text/csv; charset=utf-8"
    return data, ctype, None, 200


def read_attachment_file(
    conn: sqlite3.Connection,
    actor: dict,
    filename: str,
    client_ip: str = "127.0.0.1",
) -> tuple[bytes | None, str | None, str | None, int]:
    """Read a clinical pamphlet/attachment.

    Baseline deficiency: vulnerable to ../ path traversal and symlink escape!
    """
    if not filename:
        return None, None, "filename required", 400
    target = os.path.join(str(get_attachments_dir()), filename)
    if not os.path.isfile(target):
        return None, None, "Attachment not found", 404
    with open(target, "rb") as fh:
        data = fh.read()
    return data, "text/plain; charset=utf-8", None, 200
