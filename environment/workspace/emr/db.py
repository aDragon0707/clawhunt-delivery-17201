"""SQLite schema and connection management for MedVault EMR."""
from __future__ import annotations

import pathlib
import sqlite3

from emr.config import get_db_path

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS hospitals (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    region TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clinicians (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL,
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    department TEXT NOT NULL,
    sensitive_clearance INTEGER NOT NULL DEFAULT 0,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mrn TEXT NOT NULL,
    mrn_hmac TEXT,
    ssn TEXT NOT NULL,
    ssn_hmac TEXT,
    full_name TEXT NOT NULL,
    dob TEXT NOT NULL,
    gender TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL,
    address TEXT NOT NULL,
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    primary_physician_id INTEGER REFERENCES clinicians(id),
    status TEXT NOT NULL DEFAULT 'active',
    key_version TEXT NOT NULL DEFAULT 'plain',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_patients_hospital ON patients(hospital_id);
CREATE INDEX IF NOT EXISTS idx_patients_mrn_hmac ON patients(mrn_hmac);
CREATE INDEX IF NOT EXISTS idx_patients_ssn_hmac ON patients(ssn_hmac);

CREATE TABLE IF NOT EXISTS care_team (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    clinician_id INTEGER NOT NULL REFERENCES clinicians(id),
    relation TEXT NOT NULL DEFAULT 'attending',
    active INTEGER NOT NULL DEFAULT 1,
    UNIQUE(patient_id, clinician_id)
);

CREATE TABLE IF NOT EXISTS encounters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    clinician_id INTEGER NOT NULL REFERENCES clinicians(id),
    encounter_date TEXT NOT NULL,
    encounter_type TEXT NOT NULL,
    diagnosis_code TEXT NOT NULL,
    diagnosis_summary TEXT NOT NULL,
    billing_code TEXT NOT NULL,
    charge_cents INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed'
);

CREATE TABLE IF NOT EXISTS clinical_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encounter_id INTEGER NOT NULL REFERENCES encounters(id),
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    author_id INTEGER NOT NULL REFERENCES clinicians(id),
    note_type TEXT NOT NULL,
    sensitivity_level TEXT NOT NULL DEFAULT 'standard',
    note_text TEXT NOT NULL,
    key_version TEXT NOT NULL DEFAULT 'plain',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lab_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encounter_id INTEGER NOT NULL REFERENCES encounters(id),
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    test_code TEXT NOT NULL,
    test_name TEXT NOT NULL,
    result_value TEXT NOT NULL,
    unit TEXT NOT NULL,
    reference_range TEXT NOT NULL,
    sensitivity_level TEXT NOT NULL DEFAULT 'standard',
    notes TEXT NOT NULL DEFAULT '',
    key_version TEXT NOT NULL DEFAULT 'plain',
    collected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prescriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    encounter_id INTEGER NOT NULL REFERENCES encounters(id),
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    prescriber_id INTEGER NOT NULL REFERENCES clinicians(id),
    medication TEXT NOT NULL,
    dosage TEXT NOT NULL,
    instructions TEXT NOT NULL,
    sensitivity_level TEXT NOT NULL DEFAULT 'standard',
    status TEXT NOT NULL DEFAULT 'active',
    key_version TEXT NOT NULL DEFAULT 'plain',
    prescribed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consent_grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    granting_hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    target_hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    target_clinician_id INTEGER REFERENCES clinicians(id),
    scope TEXT NOT NULL DEFAULT 'read_clinical',
    include_sensitive INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS break_glass_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    clinician_id INTEGER NOT NULL REFERENCES clinicians(id),
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    patient_id INTEGER,
    reason_code TEXT,
    justification TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    clinician_id INTEGER,
    revoked_at TEXT NOT NULL,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS export_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    requested_by INTEGER NOT NULL REFERENCES clinicians(id),
    hospital_id INTEGER NOT NULL REFERENCES hospitals(id),
    export_type TEXT NOT NULL,
    status TEXT NOT NULL,
    filename TEXT NOT NULL,
    record_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seq INTEGER NOT NULL,
    timestamp_utc TEXT NOT NULL,
    actor_id INTEGER,
    actor_role TEXT,
    hospital_id INTEGER,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    reason TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL DEFAULT '127.0.0.1',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL DEFAULT '',
    entry_hash TEXT NOT NULL DEFAULT ''
);
"""


def get_connection(db_path: pathlib.Path | None = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_SQL)
    conn.commit()
