"""Cryptographic helpers for MedVault EMR (baseline legacy implementation)."""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from emr.config import load_keyring


def compute_blind_index(value: str, purpose: str = "mrn") -> str:
    """Legacy placeholder blind index (not yet wired to keyed HMAC)."""
    # Baseline deficiency: unsalted plain SHA-256 without secret key
    norm = (value or "").strip().upper()
    return hashlib.sha256(f"{purpose}:{norm}".encode("utf-8")).hexdigest()


def encrypt_field(
    plaintext: str,
    *,
    table: str,
    row_id: int | str,
    field: str,
    key_version: str | None = None,
) -> tuple[str, str]:
    """Encrypt a PHI string field.

    Baseline deficiency: returns plaintext unchanged unless explicitly requested
    with a legacy v1 key without AAD binding.
    """
    if key_version == "v1":
        kr = load_keyring()
        key_bytes = bytes.fromhex(kr["keks"]["v1"])
        nonce = os.urandom(12)
        ct = AESGCM(key_bytes).encrypt(nonce, (plaintext or "").encode("utf-8"), None)
        token = f"enc:v1:{base64.urlsafe_b64encode(nonce).decode()}:{base64.urlsafe_b64encode(ct).decode()}"
        return token, "v1"
    # Baseline deficiency: stores PHI in plaintext
    return plaintext or "", "plain"


def decrypt_field(
    stored_value: str,
    *,
    table: str,
    row_id: int | str,
    field: str,
) -> str:
    """Decrypt a stored PHI field (supports plaintext and legacy v1 ciphertext)."""
    if stored_value is None:
        return ""
    if not isinstance(stored_value, str) or not stored_value.startswith("enc:"):
        return str(stored_value)
    parts = stored_value.split(":", 3)
    if len(parts) != 4:
        return stored_value
    _, ver, nonce_b64, ct_b64 = parts
    kr = load_keyring()
    key_hex = kr["keks"].get(ver)
    if not key_hex:
        raise ValueError(f"Unknown key version: {ver}")
    key_bytes = bytes.fromhex(key_hex)
    nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
    ct = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
    return AESGCM(key_bytes).decrypt(nonce, ct, None).decode("utf-8")
