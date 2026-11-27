"""REST API endpoints for OAuth2/JWT Authentication, Profile Proxy, Audit Trail, and Security Alerts."""
from __future__ import annotations

from django.contrib.auth import authenticate
from django.utils import timezone
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken

from .models import AuditLog, SecurityAlert, User
from .patterns.factory import SecureEntityFactory
from .patterns.proxy import SensitiveResourceProxy
from .permissions import RoleBasedPermission, get_client_ip, validate_external_url_ssrf


class SecureJWTTokenAPIView(APIView):
    """OAuth2/JWT token issuance enforcing Brute-Force Lockout and MFA verification."""

    permission_classes = [AllowAny]

    def post(self, request):
        ip = get_client_ip(request)
        username = (request.data.get("username") or "").strip()
        password = request.data.get("password") or ""
        mfa_code = (request.data.get("mfa_code") or "").strip()

        candidate = User.objects.filter(username=username).first()
        if candidate and candidate.is_locked():
            AuditLog.record(
                actor=candidate,
                action="API_LOGIN_LOCKED",
                resource=f"User:{username}",
                status="BLOCKED",
                ip_address=ip,
            )
            return Response({"detail": "Account temporarily locked."}, status=status.HTTP_423_LOCKED)

        user = authenticate(request, username=username, password=password)
        if not user:
            if candidate:
                locked = candidate.register_failed_login()
                if locked:
                    SecureEntityFactory.create_security_alert(
                        title=f"API Brute Force Lockout: {username}",
                        category="Brute Force / API",
                        severity="HIGH",
                        source_ip=ip,
                        actor=candidate,
                        description="JWT endpoint triggered lockout after repeated invalid attempts.",
                    )
            AuditLog.record(
                actor=candidate,
                action="API_LOGIN_FAILED",
                resource=f"User:{username}",
                status="FAILED",
                ip_address=ip,
            )
            return Response({"detail": "Invalid credentials."}, status=status.HTTP_401_UNAUTHORIZED)

        if user.mfa_enabled and not user.verify_totp(mfa_code):
            AuditLog.record(
                actor=user,
                action="API_MFA_FAILED",
                resource=f"User:{username}",
                status="FAILED",
                ip_address=ip,
            )
            return Response({"detail": "Valid MFA TOTP code required."}, status=status.HTTP_403_FORBIDDEN)

        user.reset_failed_logins()
        refresh = RefreshToken.for_user(user)
        refresh["role"] = user.role
        AuditLog.record(
            actor=user,
            action="API_JWT_ISSUED",
            resource=f"User:{user.username}",
            status="SUCCESS",
            ip_address=ip,
        )
        return Response(
            {
                "access": str(refresh.access_token),
                "refresh": str(refresh),
                "token_type": "Bearer",
                "role": user.role,
            }
        )


class GuestProfileProxyAPIView(APIView):
    """Uses Proxy Pattern to prevent IDOR and enforce PII masking."""

    permission_classes = [IsAuthenticated]

    def get(self, request, user_id: int):
        ip = get_client_ip(request)
        target = User.objects.filter(pk=user_id).first()
        if not target:
            return Response({"detail": "Not found."}, status=status.HTTP_404_NOT_FOUND)
        proxy = SensitiveResourceProxy(request.user, ip)
        try:
            data = proxy.get_guest_profile(target)
            return Response(data)
        except Exception as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_403_FORBIDDEN)


class SecurityAlertsAPIView(APIView):
    """Restricted to ADMIN, SECURITY_OFFICER, MANAGER."""

    permission_classes = [RoleBasedPermission]
    allowed_roles = {"ADMIN", "SECURITY_OFFICER", "MANAGER"}

    def get(self, request):
        alerts = SecurityAlert.objects.all()[:50]
        return Response(
            [
                {
                    "id": a.pk,
                    "title": a.title,
                    "category": a.category,
                    "severity": a.severity,
                    "source_ip": a.source_ip,
                    "is_resolved": a.is_resolved,
                    "created_at": a.created_at.isoformat(),
                }
                for a in alerts
            ]
        )


class WebhookVerifySSRFAPIView(APIView):
    """Demonstrates SSRF Whitelist enforcement on external webhook URLs."""

    permission_classes = [RoleBasedPermission]
    allowed_roles = {"ADMIN", "SECURITY_OFFICER"}

    def post(self, request):
        ip = get_client_ip(request)
        url = request.data.get("url", "")
        try:
            validated = validate_external_url_ssrf(url)
            return Response({"status": "allowed", "url": validated, "checked_at": timezone.now().isoformat()})
        except ValueError as exc:
            AuditLog.record(
                actor=request.user,
                action="API_SSRF_BLOCKED",
                resource=str(url)[:120],
                status="BLOCKED",
                ip_address=ip,
            )
            return Response({"status": "blocked", "detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
