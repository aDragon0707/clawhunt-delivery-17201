"""Deterministic 100% synthetic regional hospital EMR dataset generator."""
from __future__ import annotations

import datetime
import sqlite3

from emr.audit import log_audit_event
from emr.auth import hash_password
from emr.config import ensure_keyring, get_attachments_dir
from emr.crypto import encrypt_field
from emr.db import init_schema

# 100% synthetic fictional hospitals, clinicians, and patients (ZERO real PII/PHI).
HOSPITALS = [
    (1, "NGH", "Northgate General Hospital", "North Metro"),
    (2, "RVC", "Riverview Specialty Clinic", "East Valley"),
    (3, "MOC", "Metro Oncology Center", "South Harbor"),
]

# Deterministic synthetic credentials for testing & clinical baseline regression
CLINICIANS = [
    # (id, username, password, full_name, role, hospital_id, dept, sensitive_clearance)
    (1, "dr_chen_ngh", "MedVault!2026#doc1", "Dr. Lin Chen", "physician", 1, "Internal Medicine", 0),
    (2, "dr_patel_ngh_psych", "MedVault!2026#psych1", "Dr. Maya Patel", "physician", 1, "Behavioral Health", 1),
    (3, "nurse_gomez_ngh", "MedVault!2026#nurse1", "Elena Gomez, RN", "nurse", 1, "Internal Medicine", 0),
    (4, "billing_ngh", "MedVault!2026#bill1", "Marcus Cole", "billing_clerk", 1, "Revenue Cycle", 0),
    (5, "dr_okafor_rvc", "MedVault!2026#doc2", "Dr. David Okafor", "physician", 2, "Cardiology", 0),
    (6, "dr_rossi_rvc_id", "MedVault!2026#id2", "Dr. Sofia Rossi", "physician", 2, "Infectious Disease", 1),
    (7, "nurse_kim_rvc", "MedVault!2026#nurse2", "Jisoo Kim, RN", "nurse", 2, "Cardiology", 0),
    (8, "billing_rvc", "MedVault!2026#bill2", "Hannah Brooks", "billing_clerk", 2, "Revenue Cycle", 0),
    (9, "dr_lindqvist_moc", "MedVault!2026#doc3", "Dr. Erik Lindqvist", "physician", 3, "Oncology", 1),
    (10, "researcher_wu", "MedVault!2026#res1", "Dr. Nora Wu", "researcher", 1, "Clinical Analytics", 0),
    (11, "compliance_lead", "MedVault!2026#comp1", "Claire Vance", "compliance_officer", 1, "Privacy & Compliance", 1),
    (12, "admin_ngh", "MedVault!2026#admin1", "Victor Hale", "admin", 1, "IT Operations", 1),
]

SYNTHETIC_PATIENTS = [
    # Hospital 1 (Northgate General) - mix of standard, elderly (>89 -> 90+ Safe Harbor!), sensitive notes, CSV formula test name/summary
    ("MRN-NGH-1001", "901-00-1001", "Alice Synthetic-Vance", "1984-05-14", "F", "555-010-1001", "alice.syn1@example.invalid", "101 Maple Test Ave, SynthCity", 1, 1, "plain"),
    ("MRN-NGH-1002", "901-00-1002", "Robert Elder-Test", "1932-11-08", "M", "555-010-1002", "robert.syn2@example.invalid", "202 Oak Test Blvd, SynthCity", 1, 1, "v1"),
    ("MRN-NGH-1003", "901-00-1003", "Clara Behavioral-Demo", "1991-03-22", "F", "555-010-1003", "clara.syn3@example.invalid", "303 Pine Test Ln, SynthCity", 1, 2, "plain"),
    ("MRN-NGH-1004", "901-00-1004", "Daniel Cardio-Sample", "1976-08-30", "M", "555-010-1004", "daniel.syn4@example.invalid", "404 Cedar Test Rd, SynthCity", 1, 1, "plain"),
    ("MRN-NGH-1005", "901-00-1005", "Evelyn Nonagenarian", "1934-02-19", "F", "555-010-1005", "evelyn.syn5@example.invalid", "505 Birch Test Way, SynthCity", 1, 1, "v1"),
    ("MRN-NGH-1006", "901-00-1006", "Frank Recovery-Demo", "1988-12-03", "M", "555-010-1006", "frank.syn6@example.invalid", "606 Elm Test Ct, SynthCity", 1, 2, "plain"),
    # Hospital 2 (Riverview Clinic)
    ("MRN-RVC-2001", "902-00-2001", "Grace Valley-Mock", "1979-07-11", "F", "555-020-2001", "grace.syn7@example.invalid", "707 River Test Dr, ValleyTown", 2, 5, "plain"),
    ("MRN-RVC-2002", "902-00-2002", "Henry Immuno-Mock", "1986-04-25", "M", "555-020-2002", "henry.syn8@example.invalid", "808 Creek Test St, ValleyTown", 2, 6, "v1"),
    ("MRN-RVC-2003", "902-00-2003", "Irene Centenarian-Mock", "1929-09-17", "F", "555-020-2003", "irene.syn9@example.invalid", "909 Lake Test Pl, ValleyTown", 2, 5, "plain"),
    ("MRN-RVC-2004", "902-00-2004", "Julian Referral-Mock", "1968-01-29", "M", "555-020-2004", "julian.syn10@example.invalid", "1010 Brook Test Ave, ValleyTown", 2, 5, "plain"),
    # Hospital 3 (Metro Oncology)
    ("MRN-MOC-3001", "903-00-3001", "Karen Onco-Synth", "1972-10-05", "F", "555-030-3001", "karen.syn11@example.invalid", "1111 Harbor Test Rd, SouthBay", 3, 9, "plain"),
    ("MRN-MOC-3002", "903-00-3002", "Liam Genomic-Synth", "1995-06-18", "M", "555-030-3002", "liam.syn12@example.invalid", "1212 Pier Test Blvd, SouthBay", 3, 9, "v1"),
]


def seed_database(conn: sqlite3.Connection, force_keyring: bool = True) -> None:
    """Populate deterministic synthetic dataset into an empty database."""
    ensure_keyring(force=force_keyring)
    init_schema(conn)
    now = datetime.datetime(2026, 12, 20, 9, 0, 0, tzinfo=datetime.timezone.utc)
    now_iso = now.isoformat()

    conn.executemany(
        "INSERT OR IGNORE INTO hospitals (id, code, name, region) VALUES (?, ?, ?, ?)",
        HOSPITALS,
    )

    for cid, uname, pwd, fname, role, hid, dept, clear in CLINICIANS:
        conn.execute(
            """
            INSERT OR IGNORE INTO clinicians
                (id, username, password_hash, full_name, role, hospital_id, department, sensitive_clearance)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (cid, uname, hash_password(pwd), fname, role, hid, dept, clear),
        )

    patient_ids: dict[str, int] = {}
    for mrn, ssn, fname, dob, gender, phone, email, addr, hid, pdoc, kv in SYNTHETIC_PATIENTS:
        e_mrn, _ = encrypt_field(mrn, table="patients", row_id=0, field="mrn", key_version=kv)
        e_ssn, _ = encrypt_field(ssn, table="patients", row_id=0, field="ssn", key_version=kv)
        e_name, _ = encrypt_field(fname, table="patients", row_id=0, field="full_name", key_version=kv)
        e_dob, _ = encrypt_field(dob, table="patients", row_id=0, field="dob", key_version=kv)
        e_phone, _ = encrypt_field(phone, table="patients", row_id=0, field="phone", key_version=kv)
        e_email, _ = encrypt_field(email, table="patients", row_id=0, field="email", key_version=kv)
        e_addr, _ = encrypt_field(addr, table="patients", row_id=0, field="address", key_version=kv)
        cur = conn.execute(
            """
            INSERT INTO patients
                (mrn, mrn_hmac, ssn, ssn_hmac, full_name, dob, gender, phone, email, address,
                 hospital_id, primary_physician_id, status, key_version, created_at, updated_at)
            VALUES (?, NULL, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
            """,
            (e_mrn, e_ssn, e_name, e_dob, gender, e_phone, e_email, e_addr, hid, pdoc, kv, now_iso, now_iso),
        )
        pid = int(cur.lastrowid)
        patient_ids[mrn] = pid
        # Care team: primary physician + department nurse
        conn.execute(
            "INSERT OR IGNORE INTO care_team (patient_id, clinician_id, relation) VALUES (?, ?, 'primary')",
            (pid, pdoc),
        )
        if hid == 1:
            conn.execute(
                "INSERT OR IGNORE INTO care_team (patient_id, clinician_id, relation) VALUES (?, ?, 'care_nurse')",
                (pid, 3),
            )
        elif hid == 2:
            conn.execute(
                "INSERT OR IGNORE INTO care_team (patient_id, clinician_id, relation) VALUES (?, ?, 'care_nurse')",
                (pid, 7),
            )

    # Create encounters, clinical notes (standard + 42 CFR Part 2 sensitive), labs, and prescriptions
    clinical_records = [
        # (mrn, doc_id, date, etype, dx_code, dx_summary, bill_code, cents, note_type, sens, note_text, lab_code, lab_name, lab_val, lab_sens, med, dose, instr, rx_sens)
        ("MRN-NGH-1001", 1, "2026-12-10", "outpatient", "I10", "Essential hypertension follow-up", "CPT-99213", 18500,
         "progress", "standard", "Patient Alice Synthetic-Vance (SSN 901-00-1001, phone 555-010-1001) BP 128/82. Continue lisinopril.",
         "BMP-01", "Basic Metabolic Panel", "Normal K+ 4.1", "standard", "Lisinopril", "10mg daily", "Take once daily in morning", "standard"),
        ("MRN-NGH-1002", 1, "2026-12-11", "outpatient", "E11.9", "Type 2 diabetes mellitus monitoring", "CPT-99214", 24000,
         "progress", "standard", "Robert Elder-Test (email robert.syn2@example.invalid) HbA1c stable at 6.8%.",
         "HBA1C", "Hemoglobin A1c", "6.8", "standard", "Metformin", "500mg BID", "Take with meals", "standard"),
        ("MRN-NGH-1003", 2, "2026-12-12", "consult", "F33.1", "Major depressive disorder psychotherapy", "CPT-90837", 31000,
         "psychotherapy", "psychotherapy", "CONFIDENTIAL PSYCHOTHERAPY: Clara Behavioral-Demo reports sleep disruption; CBT session 4 completed.",
         "TSH-01", "Thyroid Stimulating Hormone", "2.1", "standard", "Sertraline", "50mg daily", "Evening dosing for mood stabilization", "psychotherapy"),
        ("MRN-NGH-1004", 1, "2026-12-13", "inpatient", "I48.91", "=HYPERLINK(\"http://evil.invalid\",\"Atrial fibrillation\")", "CPT-99223", 45000,
         "discharge", "standard", "Daniel Cardio-Sample rate controlled; contact 555-010-1004 for Holter return.",
         "TROP-I", "Troponin I", "0.01", "standard", "Apixaban", "5mg BID", "Do not skip anticoagulant doses", "standard"),
        ("MRN-NGH-1005", 1, "2026-12-14", "outpatient", "M81.0", "Age-related osteoporosis review", "CPT-99213", 19000,
         "progress", "standard", "Evelyn Nonagenarian tolerating calcium and vitamin D well; fall prevention reviewed.",
         "VITD-25", "Vitamin D 25-OH", "34", "standard", "Alendronate", "70mg weekly", "Take upright with water", "standard"),
        ("MRN-NGH-1006", 2, "2026-12-15", "consult", "F11.20", "Opioid use disorder maintenance", "CPT-99214", 26000,
         "sud_counseling", "substance_abuse", "42 CFR PART 2 PROTECTED: Frank Recovery-Demo adherent to buprenorphine MAT program.",
         "UDS-01", "Urine Toxicology Screen", "Compliant", "substance_abuse", "Buprenorphine-Naloxone", "8/2mg daily", "Sublingual film daily", "substance_abuse"),
        ("MRN-RVC-2001", 5, "2026-12-12", "outpatient", "I25.10", "Coronary artery disease stable angina", "CPT-99214", 28000,
         "cardiology", "standard", "Grace Valley-Mock stress echocardiogram negative for ischemia.",
         "LIPID-01", "LDL Cholesterol", "84", "standard", "Atorvastatin", "40mg QHS", "Take at bedtime", "standard"),
        ("MRN-RVC-2002", 6, "2026-12-13", "consult", "B20", "HIV viral load suppression check", "CPT-99215", 35000,
         "id_consult", "hiv_status", "SENSITIVE HIV RECORD: Henry Immuno-Mock viral load undetectable (<20 copies/mL); ART adherence 100%.",
         "HIV-VL", "HIV-1 RNA Viral Load", "<20 copies/mL", "hiv_status", "Bictegravir-FTC-TAF", "1 tab daily", "Continue daily ART regimen", "hiv_status"),
        ("MRN-RVC-2003", 5, "2026-12-14", "outpatient", "I50.9", "Heart failure outpatient titration", "CPT-99213", 21000,
         "cardiology", "standard", "Irene Centenarian-Mock euvolemic; MRN-RVC-2003 home weight log reviewed.",
         "BNP-01", "B-Type Natriuretic Peptide", "110", "standard", "Furosemide", "20mg daily", "Monitor daily weight", "standard"),
        ("MRN-RVC-2004", 5, "2026-12-15", "referral", "I35.0", "Aortic stenosis surgical referral", "CPT-99244", 39000,
         "referral", "standard", "Julian Referral-Mock referred to Northgate General cardiology consultation.",
         "ECHO-01", "Aortic Valve Area", "0.9 cm2", "standard", "Metoprolol Succinate", "25mg daily", "Hold if HR < 55", "standard"),
        ("MRN-MOC-3001", 9, "2026-12-14", "outpatient", "C50.919", "Breast oncology surveillance", "CPT-99214", 42000,
         "oncology", "standard", "Karen Onco-Synth post-adjuvant surveillance imaging clear.",
         "CBC-01", "Complete Blood Count", "WBC 6.2", "standard", "Letrozole", "2.5mg daily", "Continue endocrine therapy", "standard"),
        ("MRN-MOC-3002", 9, "2026-12-15", "consult", "Z15.01", "Hereditary BRCA1 genetic counseling", "CPT-96040", 48000,
         "genetics", "genetic", "SENSITIVE GENETIC PANEL: Liam Genomic-Synth pathogenic BRCA1 variant counseling completed.",
         "GEN-BRCA", "BRCA1/2 Sequencing", "Pathogenic c.68_69delAG", "genetic", "Vitamin D3", "1000 IU daily", "Preventive supplement", "standard"),
    ]

    for rec in clinical_records:
        (mrn, doc_id, edate, etype, dx_code, dx_sum, bcode, cents,
         ntype, nsens, ntext, lcode, lname, lval, lsens, med, dose, instr, rxsens) = rec
        pid = patient_ids[mrn]
        hid = conn.execute("SELECT hospital_id FROM patients WHERE id = ?", (pid,)).fetchone()["hospital_id"]
        ecur = conn.execute(
            """
            INSERT INTO encounters
                (patient_id, hospital_id, clinician_id, encounter_date, encounter_type,
                 diagnosis_code, diagnosis_summary, billing_code, charge_cents, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed')
            """,
            (pid, hid, doc_id, edate, etype, dx_code, dx_sum, bcode, cents),
        )
        eid = int(ecur.lastrowid)
        conn.execute(
            """
            INSERT INTO clinical_notes
                (encounter_id, patient_id, hospital_id, author_id, note_type, sensitivity_level, note_text, key_version, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'plain', ?)
            """,
            (eid, pid, hid, doc_id, ntype, nsens, ntext, now_iso),
        )
        conn.execute(
            """
            INSERT INTO lab_results
                (encounter_id, patient_id, hospital_id, test_code, test_name, result_value, unit,
                 reference_range, sensitivity_level, notes, key_version, collected_at)
            VALUES (?, ?, ?, ?, ?, ?, 'unit', 'ref', ?, '', 'plain', ?)
            """,
            (eid, pid, hid, lcode, lname, lval, lsens, now_iso),
        )
        conn.execute(
            """
            INSERT INTO prescriptions
                (encounter_id, patient_id, hospital_id, prescriber_id, medication, dosage,
                 instructions, sensitivity_level, status, key_version, prescribed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 'plain', ?)
            """,
            (eid, pid, hid, doc_id, med, dose, instr, rxsens, now_iso),
        )

    # Seed deterministic active (far-future) and expired (far-past) cross-hospital consents
    # so Docker image build age never alters fixture validity.
    future_exp = "2035-01-01T00:00:00+00:00"
    past_exp = "2020-01-01T00:00:00+00:00"
    conn.execute(
        """
        INSERT INTO consent_grants
            (patient_id, granting_hospital_id, target_hospital_id, target_clinician_id,
             scope, include_sensitive, expires_at, revoked, created_at)
        VALUES (?, 2, 1, 1, 'read_clinical', 0, ?, 0, ?)
        """,
        (patient_ids["MRN-RVC-2004"], future_exp, now_iso),
    )
    # Seed one EXPIRED consent: Riverview patient MRN-RVC-2001 -> Dr. Lin Chen (should be DENIED!)
    conn.execute(
        """
        INSERT INTO consent_grants
            (patient_id, granting_hospital_id, target_hospital_id, target_clinician_id,
             scope, include_sensitive, expires_at, revoked, created_at)
        VALUES (?, 2, 1, 1, 'read_clinical', 0, ?, 0, ?)
        """,
        (patient_ids["MRN-RVC-2001"], past_exp, now_iso),
    )

    # Seed safe sample clinical attachment inside attachments dir
    att_dir = get_attachments_dir()
    (att_dir / "patient_welcome_guide.txt").write_text(
        "MedVault Regional Hospital Group — Synthetic Patient Orientation Pamphlet (Non-PHI).\n",
        encoding="utf-8",
    )

    # Initial bootstrap audit event
    log_audit_event(
        conn,
        actor_id=12,
        actor_role="admin",
        hospital_id=1,
        action="SYSTEM_SEED",
        resource_type="database",
        resource_id="medvault",
        outcome="SUCCESS",
        severity="INFO",
        reason="Initial synthetic EMR database bootstrap",
        metadata={"hospitals": len(HOSPITALS), "patients": len(SYNTHETIC_PATIENTS)},
    )
    conn.commit()
