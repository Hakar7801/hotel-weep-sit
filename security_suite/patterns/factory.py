"""Factory Pattern: Unified, secure creation of tokens, invoices, and security alerts."""
from __future__ import annotations

from datetime import timedelta
import secrets
from typing import Any, Optional

from django.utils import timezone

from security_suite.crypto import get_crypto_engine


class SecureEntityFactory:
    """Creates security-critical domain entities with cryptographic signatures and defaults."""

    @staticmethod
    def create_smart_lock_token_payload(booking_id: int, room_number: str, valid_hours: int = 24) -> dict[str, Any]:
        """Generate a cryptographically random, time-limited, HMAC-signed QR/NFC room key."""
        crypto = get_crypto_engine()
        now = timezone.now()
        expires_at = now + timedelta(hours=valid_hours)
        raw_secret = secrets.token_urlsafe(24)
        qr_code_payload = f"AEGIS|B{booking_id}|R{room_number}|{int(expires_at.timestamp())}|{raw_secret}"
        signature = crypto.sign_payload(qr_code_payload)
        nfc_uid = f"NFC-{secrets.token_hex(6).upper()}"
        return {
            "token_hash": crypto.sign_payload(raw_secret),
            "qr_payload": f"{qr_code_payload}|{signature[:16]}",
            "nfc_uid": nfc_uid,
            "expires_at": expires_at,
            "signature": signature,
        }

    @staticmethod
    def create_invoice_signature(invoice_number: str, booking_id: int, total_amount: str, status: str) -> str:
        """Produce a tamper-evident HMAC-SHA256 seal for an electronic invoice."""
        crypto = get_crypto_engine()
        canonical = f"{invoice_number}|B{booking_id}|{total_amount}|{status}"
        return crypto.sign_payload(canonical)

    @staticmethod
    def create_security_alert(
        *,
        title: str,
        category: str,
        severity: str,
        source_ip: str,
        description: str,
        actor: Optional[Any] = None,
    ) -> Any:
        """Factory method for standardized SOC SecurityAlert objects."""
        from security_suite.models import SecurityAlert

        return SecurityAlert.objects.create(
            title=title,
            category=category,
            severity=severity,
            source_ip=source_ip or "127.0.0.1",
            description=description,
            actor=actor if (actor and getattr(actor, "is_authenticated", False)) else None,
        )
