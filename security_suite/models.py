"""Security models: Custom RBAC User with AES-256 PII & MFA, WorkShift, Chained AuditLog, and SecurityAlert."""
from __future__ import annotations

from datetime import timedelta
import json
from typing import Any, Optional

from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone
import pyotp

from .crypto import get_crypto_engine, mask_sensitive, sanitize_dict_for_logs


class User(AbstractUser):
    """Custom user model implementing strict RBAC, encrypted PII, MFA (TOTP), and Brute-Force Lockout."""

    class Role(models.TextChoices):
        ADMIN = "ADMIN", "System Admin / مدير النظام"
        SECURITY_OFFICER = "SECURITY_OFFICER", "Security Officer / ضابط الأمن السيبراني"
        MANAGER = "MANAGER", "Hotel Manager / مدير الفندق"
        RECEPTIONIST = "RECEPTIONIST", "Receptionist / موظف الاستقبال"
        RESTAURANT_STAFF = "RESTAURANT_STAFF", "Restaurant & POS Staff / موظف المطعم"
        HOUSEKEEPING = "HOUSEKEEPING", "Housekeeping & Maintenance / التدبير والصيانة"
        GUEST = "GUEST", "Guest / نزيل"

    role = models.CharField(max_length=32, choices=Role.choices, default=Role.GUEST, db_index=True)
    department = models.CharField(max_length=64, blank=True, default="General")

    # Encrypted at rest via AES-256-GCM
    encrypted_phone = models.TextField(blank=True, default="")
    encrypted_national_id = models.TextField(blank=True, default="")

    # MFA (TOTP RFC 6238)
    mfa_enabled = models.BooleanField(default=False)
    encrypted_mfa_secret = models.TextField(blank=True, default="")

    # Brute-Force & Account Lockout
    failed_login_attempts = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)

    # GDPR Consent tracking
    gdpr_consent = models.BooleanField(default=True)
    gdpr_consent_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["id"]

    def set_phone(self, raw_phone: str) -> None:
        self.encrypted_phone = get_crypto_engine().encrypt_text(raw_phone.strip()) if raw_phone else ""

    def get_decrypted_phone(self) -> str:
        return get_crypto_engine().decrypt_text(self.encrypted_phone) if self.encrypted_phone else ""

    def set_national_id(self, raw_id: str) -> None:
        self.encrypted_national_id = get_crypto_engine().encrypt_text(raw_id.strip()) if raw_id else ""

    def get_decrypted_national_id(self) -> str:
        return get_crypto_engine().decrypt_text(self.encrypted_national_id) if self.encrypted_national_id else ""

    @property
    def masked_phone(self) -> str:
        return mask_sensitive(self.get_decrypted_phone(), 4)

    @property
    def masked_national_id(self) -> str:
        return mask_sensitive(self.get_decrypted_national_id(), 4)

    def ensure_mfa_secret(self) -> str:
        crypto = get_crypto_engine()
        if not self.encrypted_mfa_secret:
            secret = pyotp.random_base32()
            self.encrypted_mfa_secret = crypto.encrypt_text(secret)
            self.save(update_fields=["encrypted_mfa_secret"])
            return secret
        return crypto.decrypt_text(self.encrypted_mfa_secret)

    def verify_totp(self, code: str) -> bool:
        if not self.encrypted_mfa_secret:
            return False
        secret = get_crypto_engine().decrypt_text(self.encrypted_mfa_secret)
        totp = pyotp.TOTP(secret)
        return totp.verify((code or "").strip(), valid_window=1)

    def current_totp_demo_code(self) -> str:
        """Helper for live academic demo/preview when MFA is enabled."""
        if not self.encrypted_mfa_secret:
            return ""
        secret = get_crypto_engine().decrypt_text(self.encrypted_mfa_secret)
        return pyotp.TOTP(secret).now()

    def is_locked(self) -> bool:
        return bool(self.locked_until and self.locked_until > timezone.now())

    def register_failed_login(self, max_attempts: int = 5, lockout_minutes: int = 15) -> bool:
        """Increment failed login counter and lock account once threshold is reached."""
        self.failed_login_attempts += 1
        locked_now = False
        if self.failed_login_attempts >= max_attempts:
            self.locked_until = timezone.now() + timedelta(minutes=lockout_minutes)
            locked_now = True
        self.save(update_fields=["failed_login_attempts", "locked_until"])
        return locked_now

    def reset_failed_logins(self) -> None:
        if self.failed_login_attempts or self.locked_until:
            self.failed_login_attempts = 0
            self.locked_until = None
            self.save(update_fields=["failed_login_attempts", "locked_until"])

    @property
    def is_staff_member(self) -> bool:
        return self.role != self.Role.GUEST


class WorkShift(models.Model):
    """Subsystem 5: Employee work shift scheduling & active shift tracking."""

    class ShiftType(models.TextChoices):
        MORNING = "MORNING", "Morning Shift (06:00 - 14:00)"
        EVENING = "EVENING", "Evening Shift (14:00 - 22:00)"
        NIGHT = "NIGHT", "Night Shift (22:00 - 06:00)"

    staff = models.ForeignKey(User, on_delete=models.CASCADE, related_name="shifts")
    shift_date = models.DateField(default=timezone.localdate)
    shift_type = models.CharField(max_length=16, choices=ShiftType.choices, default=ShiftType.MORNING)
    station = models.CharField(max_length=64, default="Front Desk")
    is_active = models.BooleanField(default=True)
    notes = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-shift_date", "shift_type"]
        constraints = [
            models.UniqueConstraint(fields=["staff", "shift_date", "shift_type"], name="unique_staff_shift_slot")
        ]

    def __str__(self) -> str:
        return f"{self.staff.username} - {self.shift_date} ({self.shift_type})"


class AuditLog(models.Model):
    """
    Tamper-evident Non-Repudiation Audit Trail:
    Each log entry chains to the previous entry's hash and signs its payload with HMAC-SHA256.
    """

    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="audit_logs")
    actor_username = models.CharField(max_length=150, default="anonymous")
    actor_role = models.CharField(max_length=32, default="ANONYMOUS")
    action = models.CharField(max_length=100, db_index=True)
    resource = models.CharField(max_length=150)
    status = models.CharField(max_length=24, default="SUCCESS", db_index=True)  # SUCCESS | BLOCKED | FAILED
    ip_address = models.GenericIPAddressField(null=True, blank=True, default="127.0.0.1")
    details_json = models.TextField(default="{}")
    prev_hash = models.CharField(max_length=64, default="GENESIS")
    record_hash = models.CharField(max_length=64, editable=False)

    class Meta:
        ordering = ["-id"]

    @classmethod
    def record(
        cls,
        *,
        actor: Optional[User],
        action: str,
        resource: str,
        status: str = "SUCCESS",
        ip_address: str = "127.0.0.1",
        details: Optional[dict[str, Any]] = None,
    ) -> "AuditLog":
        crypto = get_crypto_engine()
        safe_details = json.dumps(sanitize_dict_for_logs(details or {}), ensure_ascii=False, sort_keys=True)
        last_entry = cls.objects.order_by("-id").only("record_hash").first()
        prev_hash = last_entry.record_hash if last_entry else "GENESIS"

        uname = actor.username if (actor and getattr(actor, "is_authenticated", False)) else "anonymous"
        urole = getattr(actor, "role", "ANONYMOUS") if (actor and getattr(actor, "is_authenticated", False)) else "ANONYMOUS"

        payload = f"{prev_hash}|{uname}|{urole}|{action}|{resource}|{status}|{ip_address}|{safe_details}"
        rec_hash = crypto.sign_payload(payload)

        return cls.objects.create(
            actor=actor if (actor and getattr(actor, "is_authenticated", False)) else None,
            actor_username=uname,
            actor_role=urole,
            action=action,
            resource=resource,
            status=status,
            ip_address=ip_address or "127.0.0.1",
            details_json=safe_details,
            prev_hash=prev_hash,
            record_hash=rec_hash,
        )

    def verify_integrity(self) -> bool:
        """Verify that this audit record has not been altered in the database."""
        crypto = get_crypto_engine()
        payload = (
            f"{self.prev_hash}|{self.actor_username}|{self.actor_role}|"
            f"{self.action}|{self.resource}|{self.status}|{self.ip_address}|{self.details_json}"
        )
        return crypto.verify_signature(payload, self.record_hash)


class SecurityAlert(models.Model):
    """Real-time SOC Security Alerts (Subsystem 6 & Phase 6 Monitoring)."""

    class Severity(models.TextChoices):
        CRITICAL = "CRITICAL", "Critical / حرج"
        HIGH = "HIGH", "High / عالي"
        MEDIUM = "MEDIUM", "Medium / متوسط"
        LOW = "LOW", "Low / منخفض"

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    title = models.CharField(max_length=180)
    category = models.CharField(max_length=64, db_index=True)
    severity = models.CharField(max_length=16, choices=Severity.choices, default=Severity.HIGH, db_index=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True, default="127.0.0.1")
    actor = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    description = models.TextField()
    is_resolved = models.BooleanField(default=False, db_index=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolved_by = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.SET_NULL, related_name="resolved_alerts"
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.title}"
