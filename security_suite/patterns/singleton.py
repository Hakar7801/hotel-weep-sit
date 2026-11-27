"""Singleton Pattern: Thread-safe security configuration vault and DB connection monitor."""
from __future__ import annotations

import threading
from typing import Any, Dict

from django.db import connections


class SingletonMeta(type):
    """Thread-safe Singleton metaclass using double-checked locking."""

    _instances: Dict[type, Any] = {}
    _lock: threading.Lock = threading.Lock()

    def __call__(cls, *args: Any, **kwargs: Any) -> Any:
        if cls not in cls._instances:
            with cls._lock:
                if cls not in cls._instances:
                    cls._instances[cls] = super().__call__(*args, **kwargs)
        return cls._instances[cls]


class SecurityConfigVault(metaclass=SingletonMeta):
    """Centralized Singleton holding runtime security policies and compliance thresholds."""

    def __init__(self) -> None:
        self.policy = {
            "max_failed_logins": 5,
            "lockout_minutes": 15,
            "captcha_after_failures": 2,
            "jwt_access_minutes": 15,
            "smart_lock_default_ttl_hours": 24,
            "rate_limit_per_min": 100,
            "pci_dss_store_cvv": False,
            "forced_checkout_settlement": True,
        }

    def get(self, key: str, default: Any = None) -> Any:
        return self.policy.get(key, default)


class DatabaseConnectionManager(metaclass=SingletonMeta):
    """Singleton Pattern for managing and inspecting secure database connections."""

    def check_health(self) -> Dict[str, Any]:
        conn = connections["default"]
        conn.ensure_connection()
        vendor = conn.vendor
        return {
            "status": "healthy",
            "vendor": vendor,
            "atomic_requests": bool(conn.settings_dict.get("ATOMIC_REQUESTS", False)),
            "parameterized_orm": True,
        }
