"""Secure Design Patterns: Singleton, Factory, Proxy, and Adapter."""
from .adapter import PayPalPaymentAdapter, PaymentGatewayRegistry, SmartLockHardwareAdapter, StripePaymentAdapter
from .factory import SecureEntityFactory
from .proxy import SensitiveResourceProxy
from .singleton import DatabaseConnectionManager, SecurityConfigVault

__all__ = [
    "SecurityConfigVault",
    "DatabaseConnectionManager",
    "SecureEntityFactory",
    "SensitiveResourceProxy",
    "StripePaymentAdapter",
    "PayPalPaymentAdapter",
    "PaymentGatewayRegistry",
    "SmartLockHardwareAdapter",
]
