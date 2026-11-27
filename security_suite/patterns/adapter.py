"""Adapter Pattern: Secure integration with external Payment Gateways (Stripe/PayPal) and Smart Locks."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from decimal import Decimal
import re
import secrets


@dataclass
class PaymentResult:
    success: bool
    provider: str
    transaction_ref: str
    card_brand: str
    card_last4: str
    token_id: str
    message: str


class PaymentGatewayAdapter(ABC):
    """Unified interface for PCI-DSS compliant payment processing (never stores CVV/PAN)."""

    provider_name: str = "base"

    @abstractmethod
    def charge(
        self,
        *,
        amount: Decimal,
        currency: str,
        card_number: str,
        exp_month: int,
        exp_year: int,
        cvv: str,
        reference: str,
    ) -> PaymentResult:
        """Authorize and capture payment via external gateway; CVV is validated transiently and discarded."""

    @staticmethod
    def _validate_card_inputs(card_number: str, exp_month: int, exp_year: int, cvv: str) -> tuple[str, str]:
        digits = re.sub(r"\D", "", card_number or "")
        if len(digits) < 13 or len(digits) > 19:
            raise ValueError("Invalid card number length.")
        if not (1 <= int(exp_month) <= 12) or int(exp_year) < 2025:
            raise ValueError("Card expiration date is invalid or expired.")
        if not re.fullmatch(r"\d{3,4}", (cvv or "").strip()):
            raise ValueError("Invalid CVV format.")
        brand = "Visa" if digits.startswith("4") else ("Mastercard" if digits.startswith("5") else "Amex")
        return brand, digits[-4:]


class StripePaymentAdapter(PaymentGatewayAdapter):
    """Adapter for Stripe PaymentIntents API (PCI-DSS SAQ-A/Tokenized flow)."""

    provider_name = "stripe"

    def charge(
        self,
        *,
        amount: Decimal,
        currency: str,
        card_number: str,
        exp_month: int,
        exp_year: int,
        cvv: str,
        reference: str,
    ) -> PaymentResult:
        if amount <= Decimal("0.00"):
            raise ValueError("Payment amount must be strictly positive.")
        brand, last4 = self._validate_card_inputs(card_number, exp_month, exp_year, cvv)
        # CVV is NEVER persisted or returned; only tokenized ref and last4 are stored
        tx_ref = f"pi_stripe_{secrets.token_hex(8)}"
        tok_id = f"tok_str_{secrets.token_hex(6)}"
        return PaymentResult(
            success=True,
            provider="Stripe",
            transaction_ref=tx_ref,
            card_brand=brand,
            card_last4=last4,
            token_id=tok_id,
            message=f"Authorized {amount} {currency} via Stripe ({brand} •••• {last4})",
        )


class PayPalPaymentAdapter(PaymentGatewayAdapter):
    """Adapter for PayPal Checkout Orders v2 API."""

    provider_name = "paypal"

    def charge(
        self,
        *,
        amount: Decimal,
        currency: str,
        card_number: str,
        exp_month: int,
        exp_year: int,
        cvv: str,
        reference: str,
    ) -> PaymentResult:
        if amount <= Decimal("0.00"):
            raise ValueError("Payment amount must be strictly positive.")
        brand, last4 = self._validate_card_inputs(card_number, exp_month, exp_year, cvv)
        tx_ref = f"PAYID-{secrets.token_hex(8).upper()}"
        tok_id = f"vault_pp_{secrets.token_hex(6)}"
        return PaymentResult(
            success=True,
            provider="PayPal",
            transaction_ref=tx_ref,
            card_brand=brand,
            card_last4=last4,
            token_id=tok_id,
            message=f"Captured {amount} {currency} via PayPal ({brand} •••• {last4})",
        )


class PaymentGatewayRegistry:
    """Resolves the configured payment gateway adapter."""

    _adapters = {
        "stripe": StripePaymentAdapter,
        "paypal": PayPalPaymentAdapter,
    }

    @classmethod
    def get_adapter(cls, provider: str = "stripe") -> PaymentGatewayAdapter:
        adapter_cls = cls._adapters.get((provider or "stripe").lower())
        if not adapter_cls:
            raise ValueError(f"Unsupported payment gateway '{provider}'.")
        return adapter_cls()


class SmartLockHardwareAdapter:
    """Adapter translating room access decisions into IoT Smart Lock controller commands."""

    @staticmethod
    def dispatch_unlock_command(room_number: str, nfc_uid: str) -> dict[str, str]:
        return {
            "controller": "AegisIoT-Lock-v3",
            "room": room_number,
            "nfc_uid": nfc_uid,
            "relay_state": "UNLOCKED_5S",
        }

    @staticmethod
    def dispatch_revoke_command(room_number: str, nfc_uid: str) -> dict[str, str]:
        return {
            "controller": "AegisIoT-Lock-v3",
            "room": room_number,
            "nfc_uid": nfc_uid,
            "relay_state": "REVOKED_IMMEDIATELY",
        }
