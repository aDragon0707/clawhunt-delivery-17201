"""HIPAA Safe-Harbor redaction, CSV sanitization, and log scrubbing (baseline)."""
from __future__ import annotations

import datetime


def sanitize_csv_cell(value: object) -> str:
    """Baseline deficiency: returns raw cell value without neutralizing formula prefixes."""
    if value is None:
        return ""
    return str(value)


def redact_free_text(text: str, patient_names: list[str] | None = None) -> str:
    """Baseline deficiency: does not scrub SSN, phone, email, MRN, or names."""
    return text or ""


def compute_age_bucket(dob_str: str, ref_year: int | None = None) -> tuple[str, int | None]:
    """Baseline deficiency: returns exact birth year even for ages > 89."""
    try:
        year = int(str(dob_str)[:4])
        now_year = ref_year or datetime.datetime.now(datetime.timezone.utc).year
        age = max(0, now_year - year)
        return str(age), year
    except Exception:
        return "unknown", None


def deidentify_patient_for_research(patient: dict, encounters: list[dict], notes: list[dict]) -> dict:
    """Produce a research cohort row.

    Baseline deficiency: leaks full_name, mrn, ssn, dob, email, phone, and raw notes!
    """
    return {
        "cohort_id": f"P-{patient['id']:04d}",
        "hospital_id": patient["hospital_id"],
        "full_name": patient["full_name"],
        "mrn": patient["mrn"],
        "ssn": patient["ssn"],
        "dob": patient["dob"],
        "email": patient["email"],
        "phone": patient["phone"],
        "gender": patient["gender"],
        "diagnosis_codes": ";".join(e["diagnosis_code"] for e in encounters),
        "diagnosis_summary": " | ".join(e["diagnosis_summary"] for e in encounters),
        "note_summary": " | ".join(n["note_text"] for n in notes),
    }


def scrub_log_message(message: str) -> str:
    """Baseline deficiency: logs raw message including PHI and bearer tokens."""
    return message
