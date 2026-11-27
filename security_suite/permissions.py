"""Strict RBAC permissions, object-level IDOR guards, and SSRF URL whitelist validation."""
from __future__ import annotations

from functools import wraps
import ipaddress
import socket
from typing import Callable, Iterable
from urllib.parse import urlparse

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.http import HttpRequest, HttpResponse
from rest_framework.permissions import BasePermission

from .models import AuditLog
from .patterns.factory import SecureEntityFactory


def get_client_ip(request: HttpRequest) -> str:
    xff = request.META.get("HTTP_X_FORWARDED_FOR")
    if xff:
        return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "127.0.0.1") or "127.0.0.1"


def require_roles(allowed_roles: Iterable[str]) -> Callable:
    """View decorator enforcing strict RBAC and logging any unauthorized privilege escalation attempts."""
    allowed_set = set(allowed_roles)

    def decorator(view_func: Callable) -> Callable:
        @wraps(view_func)
        def _wrapped(request: HttpRequest, *args, **kwargs) -> HttpResponse:
            if not request.user.is_authenticated:
                from django.contrib.auth.views import redirect_to_login

                return redirect_to_login(request.get_full_path())

            user_role = getattr(request.user, "role", "GUEST")
            if user_role not in allowed_set and not request.user.is_superuser:
                ip = get_client_ip(request)
                AuditLog.record(
                    actor=request.user,
                    action="PRIVILEGE_ESCALATION_BLOCKED",
                    resource=request.path,
                    status="BLOCKED",
                    ip_address=ip,
                    details={"user_role": user_role, "required_roles": sorted(allowed_set)},
                )
                SecureEntityFactory.create_security_alert(
                    title=f"Privilege Escalation Attempt by {request.user.username}",
                    category="Broken Access Control",
                    severity="HIGH",
                    source_ip=ip,
                    actor=request.user,
                    description=f"User with role {user_role} attempted to access {request.path} requiring {sorted(allowed_set)}.",
                )
                raise PermissionDenied("Forbidden: Your role does not permit access to this resource.")

            return view_func(request, *args, **kwargs)

        return _wrapped

    return decorator


class RoleBasedPermission(BasePermission):
    """DRF Permission class checking `view.allowed_roles`."""

    def has_permission(self, request, view) -> bool:
        if not request.user or not request.user.is_authenticated:
            return False
        allowed = getattr(view, "allowed_roles", None)
        if not allowed:
            return True
        if request.user.is_superuser or request.user.role in allowed:
            return True
        ip = get_client_ip(request)
        AuditLog.record(
            actor=request.user,
            action="API_RBAC_DENIED",
            resource=request.path,
            status="BLOCKED",
            ip_address=ip,
            details={"role": request.user.role, "allowed": list(allowed)},
        )
        return False


def validate_external_url_ssrf(url: str) -> str:
    """
    OWASP #10 SSRF Protection:
    1. Only HTTPS (or HTTP only for explicit .local test hosts) allowed
    2. Hostname must be on SSRF_ALLOWED_HOSTS whitelist
    3. Blocks private, loopback, link-local, and cloud metadata IPs (169.254.169.254)
    """
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError("Invalid URL scheme or missing hostname.")

    host = parsed.hostname.lower()
    allowed_hosts = getattr(settings, "SSRF_ALLOWED_HOSTS", [])
    if host not in allowed_hosts:
        raise ValueError(f"SSRF Guard: Host '{host}' is not on the approved external whitelist.")

    if parsed.scheme != "https" and not host.endswith(".local"):
        raise ValueError("SSRF Guard: Only HTTPS external URLs are permitted.")

    # Resolve IP if reachable and block internal/metadata ranges
    try:
        resolved_ip = ipaddress.ip_address(socket.gethostbyname(host))
        if (
            resolved_ip.is_private
            or resolved_ip.is_loopback
            or resolved_ip.is_link_local
            or resolved_ip.is_multicast
            or resolved_ip.is_reserved
        ):
            raise ValueError("SSRF Guard: Target resolves to a forbidden private or metadata IP address.")
    except socket.gaierror:
        # Whitelisted external FQDN without DNS in offline sandbox is still permitted by whitelist
        pass

    return url
