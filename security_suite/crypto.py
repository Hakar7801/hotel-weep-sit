"""Cryptographic utilities: AES-256-GCM field encryption, HMAC digital signatures, and PII/PCI masking."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .secrets_manager import get_secrets_manager


class CryptoEngine:
    """Provides authenticated AES-256-GCM encryption and HMAC-SHA256 integrity signatures."""

    VERSION_PREFIX = "enc:v1:"

    def __init__(self) -> None:
        secrets = get_secrets_manager()
        raw_enc = secrets.get_secret(
            "FIELD_ENCRYPTION_KEY",
            default="aegis-palace-dev-aes256-master-key-change-in-prod",
        )
        raw_hmac = secrets.get_secret(
            "AUDIT_HMAC_KEY",
            default="aegis-palace-dev-hmac-integrity-key-change-in-prod",
        )
        # Derive a strict 256-bit (32-byte) AES key via HKDF-SHA256
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"aegis-palace-aes256-salt",
            info=b"pii-field-encryption",
        )
        self._aes_key: bytes = hkdf.derive(raw_enc.encode("utf-8"))
        self._hmac_key: bytes = hashlib.sha256(raw_hmac.encode("utf-8")).digest()

    def encrypt_text(self, plaintext: str) -> str:
        """Encrypt sensitive PII/financial metadata using AES-256-GCM (authenticated encryption)."""
        if not plaintext:
            return ""
        if plaintext.startswith(self.VERSION_PREFIX):
            return plaintext
        nonce = os.urandom(12)  # 96-bit unique nonce per record
        aesgcm = AESGCM(self._aes_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        token = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{self.VERSION_PREFIX}{token}"

    def decrypt_text(self, token: str) -> str:
        """Decrypt AES-256-GCM encrypted text; raises InvalidTag if tampered."""
        if not token:
            return ""
        if not token.startswith(self.VERSION_PREFIX):
            return token
        raw = base64.urlsafe_b64decode(token[len(self.VERSION_PREFIX) :].encode("ascii"))
        nonce, ciphertext = raw[:12], raw[12:]
        aesgcm = AESGCM(self._aes_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")

    def sign_payload(self, payload: str) -> str:
        """Create an HMAC-SHA256 digital signature for invoices, QR keys, and audit chaining."""
        return hmac.new(self._hmac_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_signature(self, payload: str, signature: str) -> bool:
        """Constant-time verification of an HMAC-SHA256 signature."""
        expected = self.sign_payload(payload)
        return hmac.compare_digest(expected, signature or "")


def mask_sensitive(value: str, visible_tail: int = 4) -> str:
    """Mask PII/PCI strings (e.g. National ID, Phone, Card Token) for safe display."""
    if not value:
        return ""
    clean = str(value).strip()
    if len(clean) <= visible_tail:
        return "*" * len(clean)
    return ("*" * max(4, len(clean) - visible_tail)) + clean[-visible_tail:]


def mask_email(email: str) -> str:
    """Mask email address while keeping domain readable for support verification."""
    if not email or "@" not in email:
        return mask_sensitive(email, 2)
    local, domain = email.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{domain}"


def sanitize_dict_for_logs(data: dict[str, Any]) -> dict[str, Any]:
    """Strip CVV, passwords, raw tokens, and card numbers before writing to audit logs."""
    forbidden = {"password", "cvv", "cvc", "card_number", "pan", "secret", "otp", "token"}
    cleaned: dict[str, Any] = {}
    for k, v in data.items():
        if any(bad in k.lower() for bad in forbidden):
            cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = v
    return cleaned


_engine: CryptoEngine | None = None


def get_crypto_engine() -> CryptoEngine:
    global _engine
    if _engine is None:
        _engine = CryptoEngine()
    return _engine
