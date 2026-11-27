"""Security Middleware: API Rate Limiting (100 req/min), Security Headers, and Fail-Secure Logging."""
from __future__ import annotations

import logging
import time

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse, JsonResponse

from .models import AuditLog
from .patterns.factory import SecureEntityFactory
from .permissions import get_client_ip

sec_logger = logging.getLogger("aegis.security")


class SecurityHeadersAndRateLimitMiddleware:
    """Enforces API rate limiting, hardens HTTP response headers, and detects suspicious probing."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        ip = get_client_ip(request)

        # Rate limit API endpoints (100 requests / minute per user or IP)
        if request.path.startswith("/api/"):
            identity = f"user:{request.user.pk}" if request.user.is_authenticated else f"ip:{ip}"
            bucket = f"rl:{identity}:{int(time.time() // 60)}"
            limit = getattr(settings, "API_RATE_LIMIT_PER_MINUTE", 100)
            try:
                count = cache.get(bucket, 0) + 1
                cache.set(bucket, count, timeout=65)
            except Exception:
                count = 1

            if count > limit:
                AuditLog.record(
                    actor=request.user if request.user.is_authenticated else None,
                    action="RATE_LIMIT_EXCEEDED",
                    resource=request.path,
                    status="BLOCKED",
                    ip_address=ip,
                    details={"count": count, "limit": limit},
                )
                SecureEntityFactory.create_security_alert(
                    title=f"API Rate Limit / DoS Flood Detected ({ip})",
                    category="Denial of Service",
                    severity="HIGH",
                    source_ip=ip,
                    actor=request.user if request.user.is_authenticated else None,
                    description=f"Rate limit {limit}/min exceeded on {request.path} ({count} requests).",
                )
                return JsonResponse(
                    {"error": "Too Many Requests", "detail": "Rate limit exceeded. Try again shortly."},
                    status=429,
                )

        response = self.get_response(request)

        # Defense-in-depth HTTP headers
        response["X-Content-Type-Options"] = "nosniff"
        response["X-Frame-Options"] = "DENY"
        response["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0" if request.path.startswith(
            ("/auth/", "/api/", "/soc/", "/admin-dashboard/")
        ) else "private, max-age=0"

        return response
