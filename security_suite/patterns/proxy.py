"""Proxy Pattern: Controls access to sensitive PII, financial invoices, and audit logs."""
from __future__ import annotations

from typing import Any

from django.core.exceptions import PermissionDenied

from security_suite.crypto import mask_email, mask_sensitive


class SensitiveResourceProxy:
    """
    Protection Proxy Pattern:
    Intercepts reads of sensitive guest PII and financial objects to enforce:
    1. Role-Based Access Control (RBAC)
    2. Object-level IDOR ownership checks
    3. Mandatory Audit Logging & Field Masking for non-privileged roles
    """

    PRIVILEGED_ROLES = {"ADMIN", "SECURITY_OFFICER", "MANAGER"}
    FRONTDESK_ROLES = {"RECEPTIONIST"}

    def __init__(self, actor: Any, ip_address: str = "127.0.0.1") -> None:
        self.actor = actor
        self.ip_address = ip_address

    def get_guest_profile(self, guest_user: Any) -> dict[str, Any]:
        """Enforce RBAC + IDOR check before exposing decrypted or masked PII."""
        from security_suite.models import AuditLog

        if not self.actor or not self.actor.is_authenticated:
            raise PermissionDenied("Authentication required to access guest PII.")

        is_owner = self.actor.pk == guest_user.pk
        role = getattr(self.actor, "role", "GUEST")

        if not (is_owner or role in self.PRIVILEGED_ROLES or role in self.FRONTDESK_ROLES):
            AuditLog.record(
                actor=self.actor,
                action="UNAUTHORIZED_PII_ACCESS",
                resource=f"User:{guest_user.pk}",
                status="BLOCKED",
                ip_address=self.ip_address,
                details={"reason": "IDOR/RBAC blocked"},
            )
            raise PermissionDenied("Access denied: insufficient privileges to view guest profile.")

        AuditLog.record(
            actor=self.actor,
            action="READ_GUEST_PII",
            resource=f"User:{guest_user.pk}",
            status="SUCCESS",
            ip_address=self.ip_address,
            details={"mode": "full" if (is_owner or role in self.PRIVILEGED_ROLES) else "masked"},
        )

        raw_national_id = guest_user.get_decrypted_national_id()
        raw_phone = guest_user.get_decrypted_phone()

        # Least Privilege: Receptionist sees masked National ID; Owner/Admin/Security sees full
        if is_owner or role in {"ADMIN", "SECURITY_OFFICER"}:
            return {
                "username": guest_user.username,
                "full_name": guest_user.get_full_name() or guest_user.username,
                "email": guest_user.email,
                "phone": raw_phone,
                "national_id": raw_national_id,
                "masked": False,
            }

        return {
            "username": guest_user.username,
            "full_name": guest_user.get_full_name() or guest_user.username,
            "email": mask_email(guest_user.email),
            "phone": mask_sensitive(raw_phone, 4),
            "national_id": mask_sensitive(raw_national_id, 4),
            "masked": True,
        }

    def authorize_booking_access(self, booking: Any) -> None:
        """Prevent IDOR on bookings & invoices."""
        from security_suite.models import AuditLog

        role = getattr(self.actor, "role", "GUEST")
        allowed_staff = {"ADMIN", "MANAGER", "RECEPTIONIST", "SECURITY_OFFICER", "RESTAURANT_STAFF"}
        if booking.guest_id != self.actor.pk and role not in allowed_staff:
            AuditLog.record(
                actor=self.actor,
                action="IDOR_ATTEMPT_BOOKING",
                resource=f"Booking:{booking.pk}",
                status="BLOCKED",
                ip_address=self.ip_address,
                details={"target_guest_id": booking.guest_id},
            )
            raise PermissionDenied("IDOR Protection: You do not own this booking.")
