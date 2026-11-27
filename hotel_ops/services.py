"""
Secure Hotel Business Logic Layer:
- Server-side price computation (anti-Payment Tampering)
- PCI-DSS Payment Gateway Adapter execution (never stores CVV)
- Forced Business Logic (blocks check-out on unpaid folio)
- Automatic folio linking for Restaurant & Additional Services
- Time-limited QR/NFC Smart Lock issuance and immediate check-out revocation
"""
from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Optional

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from security_suite.models import AuditLog, User
from security_suite.patterns.adapter import PaymentGatewayRegistry, SmartLockHardwareAdapter
from security_suite.patterns.factory import SecureEntityFactory

from .models import (
    AdditionalServiceBooking,
    AdditionalServiceCatalog,
    Booking,
    Invoice,
    MenuItem,
    PromoCode,
    RestaurantOrder,
    RestaurantOrderItem,
    Room,
    SmartLockLog,
    SmartLockToken,
)

VAT_RATE = Decimal("0.15")


def recalculate_booking_totals(booking: Booking) -> Booking:
    """Recompute total_amount & sync digitally signed Invoice purely on the server."""
    subtotal = booking.room_subtotal
    discount = booking.discount_amount
    taxable = max(Decimal("0.00"), subtotal - discount + booking.services_total)
    tax = (taxable * VAT_RATE).quantize(Decimal("0.01"))
    total = (taxable + tax).quantize(Decimal("0.01"))

    booking.tax_amount = tax
    booking.total_amount = total
    booking.save(update_fields=["services_total", "tax_amount", "total_amount"])

    invoice = getattr(booking, "invoice", None)
    if invoice:
        invoice.total_amount = total
        invoice.paid_amount = booking.paid_amount
        if booking.paid_amount >= total:
            invoice.status = Invoice.Status.PAID
        elif booking.paid_amount > Decimal("0.00"):
            invoice.status = Invoice.Status.PARTIAL
        else:
            invoice.status = Invoice.Status.PENDING
        invoice.save()
    return booking


def create_secure_booking(
    *,
    guest: User,
    room: Room,
    check_in_date: date,
    check_out_date: date,
    channel: str = Booking.Channel.ONLINE,
    promo_code_str: str = "",
    special_requests: str = "",
    ip_address: str = "127.0.0.1",
    submitted_client_price: Optional[Decimal] = None,
) -> Booking:
    """Create a booking computing all rates strictly server-side."""
    if check_out_date <= check_in_date:
        raise ValueError("تاريخ المغادرة يجب أن يكون بعد تاريخ الوصول.")
    if room.status == Room.Status.MAINTENANCE:
        raise ValueError("هذه الغرفة في الصيانة حالياً.")

    nights = (check_out_date - check_in_date).days
    room_subtotal = (room.nightly_rate * Decimal(nights)).quantize(Decimal("0.01"))

    # Anti-tampering check BEFORE atomic transaction so security telemetry always persists
    if submitted_client_price is not None and Decimal(submitted_client_price) != room_subtotal:
        AuditLog.record(
            actor=guest,
            action="PAYMENT_TAMPERING_DETECTED",
            resource=f"Room:{room.room_number}",
            status="BLOCKED",
            ip_address=ip_address,
            details={
                "client_submitted": str(submitted_client_price),
                "server_authoritative": str(room_subtotal),
            },
        )
        SecureEntityFactory.create_security_alert(
            title=f"Price Tampering Attempt by {guest.username}",
            category="Payment Manipulation",
            severity="CRITICAL",
            source_ip=ip_address,
            actor=guest,
            description=f"Client sent price {submitted_client_price} for Room {room.room_number}; server enforced {room_subtotal}.",
        )
        raise ValueError("Security Violation: Client-side price tampering detected and blocked.")

    with transaction.atomic():
        # Prevent overlapping active bookings for the same room
        overlap = Booking.objects.filter(
            room=room,
            status__in=[Booking.Status.CONFIRMED, Booking.Status.CHECKED_IN],
            check_in_date__lt=check_out_date,
            check_out_date__gt=check_in_date,
        ).exists()
        if overlap:
            raise ValueError("الغرفة محجوزة بالفعل في التواريخ المختارة.")

        promo_obj = None
        discount_amount = Decimal("0.00")
        if promo_code_str.strip():
            promo_obj = PromoCode.objects.filter(code__iexact=promo_code_str.strip()).first()
            if not promo_obj or not promo_obj.is_valid_now():
                raise ValueError("كود الخصم غير صالح أو منتهي الصلاحية.")
            discount_amount = (room_subtotal * Decimal(promo_obj.discount_percent) / Decimal("100")).quantize(
                Decimal("0.01")
            )
            PromoCode.objects.filter(pk=promo_obj.pk).update(times_used=F("times_used") + 1)

        taxable = max(Decimal("0.00"), room_subtotal - discount_amount)
        tax_amount = (taxable * VAT_RATE).quantize(Decimal("0.01"))
        total_amount = (taxable + tax_amount).quantize(Decimal("0.01"))

        booking = Booking.objects.create(
            guest=guest,
            room=room,
            channel=channel,
            check_in_date=check_in_date,
            check_out_date=check_out_date,
            promo_code=promo_obj,
            room_subtotal=room_subtotal,
            discount_amount=discount_amount,
            tax_amount=tax_amount,
            total_amount=total_amount,
            special_requests=special_requests[:255],
        )

        Invoice.objects.create(
            booking=booking,
            total_amount=total_amount,
            paid_amount=Decimal("0.00"),
            status=Invoice.Status.PENDING,
        )

        AuditLog.record(
            actor=guest,
            action="BOOKING_CREATED",
            resource=f"Booking:{booking.booking_ref}",
            status="SUCCESS",
            ip_address=ip_address,
            details={"room": room.room_number, "total": str(total_amount), "channel": channel},
        )
        return booking


@transaction.atomic
def cancel_booking(*, booking: Booking, actor: User, ip_address: str = "127.0.0.1") -> Booking:
    """Cancel a CONFIRMED booking that has not yet been checked in."""
    if booking.status != Booking.Status.CONFIRMED:
        raise ValueError("يمكن إلغاء الحجوزات المؤكدة فقط قبل التسكين.")
    booking.status = Booking.Status.CANCELLED
    booking.save(update_fields=["status"])
    AuditLog.record(
        actor=actor,
        action="BOOKING_CANCELLED",
        resource=f"Booking:{booking.booking_ref}",
        status="SUCCESS",
        ip_address=ip_address,
        details={"room": booking.room.room_number},
    )
    return booking


@transaction.atomic
def process_booking_payment(
    *,
    booking: Booking,
    actor: User,
    provider: str,
    card_number: str,
    exp_month: int,
    exp_year: int,
    cvv: str,
    amount: Optional[Decimal] = None,
    ip_address: str = "127.0.0.1",
) -> Invoice:
    """Process PCI-DSS tokenized payment via PaymentGatewayAdapter (never stores CVV/PAN)."""
    balance = booking.balance_due
    if balance <= Decimal("0.00"):
        raise ValueError("الفاتورة مدفوعة بالكامل بالفعل.")

    charge_amount = balance if amount is None else Decimal(amount).quantize(Decimal("0.01"))
    if charge_amount <= Decimal("0.00") or charge_amount > balance:
        AuditLog.record(
            actor=actor,
            action="INVALID_PAYMENT_AMOUNT",
            resource=f"Booking:{booking.booking_ref}",
            status="BLOCKED",
            ip_address=ip_address,
            details={"requested": str(charge_amount), "balance": str(balance)},
        )
        raise ValueError("مبلغ الدفع غير صالح أو يتجاوز الرصيد المستحق.")

    adapter = PaymentGatewayRegistry.get_adapter(provider)
    result = adapter.charge(
        amount=charge_amount,
        currency="SAR",
        card_number=card_number,
        exp_month=exp_month,
        exp_year=exp_year,
        cvv=cvv,
        reference=booking.booking_ref,
    )

    booking.paid_amount = (booking.paid_amount + charge_amount).quantize(Decimal("0.01"))
    booking.save(update_fields=["paid_amount"])

    invoice = booking.invoice
    invoice.paid_amount = booking.paid_amount
    invoice.payment_provider = result.provider
    invoice.transaction_ref = result.transaction_ref
    invoice.card_brand = result.card_brand
    invoice.card_last4 = result.card_last4
    invoice.payment_token = result.token_id
    invoice.status = Invoice.Status.PAID if booking.balance_due == Decimal("0.00") else Invoice.Status.PARTIAL
    invoice.save()

    AuditLog.record(
        actor=actor,
        action="PAYMENT_CAPTURED",
        resource=f"Invoice:{invoice.invoice_number}",
        status="SUCCESS",
        ip_address=ip_address,
        details={
            "provider": result.provider,
            "amount": str(charge_amount),
            "card_last4": result.card_last4,
            "tx_ref": result.transaction_ref,
        },
    )
    return invoice


@transaction.atomic
def check_in_guest(*, booking: Booking, staff_actor: User, ip_address: str = "127.0.0.1") -> SmartLockToken:
    """Check in guest, mark room OCCUPIED, and issue a time-limited QR/NFC Smart Lock key."""
    if booking.status != Booking.Status.CONFIRMED:
        raise ValueError("يمكن التسكين فقط للحجوزات المؤكدة.")
    if booking.room.status == Room.Status.MAINTENANCE:
        raise ValueError("الغرفة تحت الصيانة حالياً.")

    booking.status = Booking.Status.CHECKED_IN
    booking.checked_in_at = timezone.now()
    booking.save(update_fields=["status", "checked_in_at"])

    booking.room.status = Room.Status.OCCUPIED
    booking.room.save(update_fields=["status"])

    payload = SecureEntityFactory.create_smart_lock_token_payload(
        booking_id=booking.pk,
        room_number=booking.room.room_number,
        valid_hours=max(24, booking.nights * 24),
    )
    token = SmartLockToken.objects.create(
        booking=booking,
        room=booking.room,
        token_hash=payload["token_hash"],
        qr_payload=payload["qr_payload"],
        nfc_uid=payload["nfc_uid"],
        expires_at=payload["expires_at"],
    )

    AuditLog.record(
        actor=staff_actor,
        action="GUEST_CHECKED_IN",
        resource=f"Booking:{booking.booking_ref}",
        status="SUCCESS",
        ip_address=ip_address,
        details={"room": booking.room.room_number, "nfc_uid": token.nfc_uid},
    )
    return token


def check_out_guest(
    *,
    booking: Booking,
    staff_actor: User,
    next_room_status: str = Room.Status.AVAILABLE,
    ip_address: str = "127.0.0.1",
) -> Booking:
    """
    Forced Business Logic:
    - Refuses Check-Out if any room, restaurant, or additional service balance remains unpaid!
    - Immediately revokes all active Smart Lock QR/NFC keys on check-out.
    """
    if booking.status != Booking.Status.CHECKED_IN:
        raise ValueError("النزيل غير مقيم حالياً لإتمام المغادرة.")

    if booking.balance_due > Decimal("0.00"):
        AuditLog.record(
            actor=staff_actor,
            action="CHECKOUT_BLOCKED_UNPAID_BALANCE",
            resource=f"Booking:{booking.booking_ref}",
            status="BLOCKED",
            ip_address=ip_address,
            details={"balance_due": str(booking.balance_due)},
        )
        SecureEntityFactory.create_security_alert(
            title=f"Unpaid Check-Out Blocked: {booking.booking_ref}",
            category="Forced Business Logic / Revenue Leak",
            severity="MEDIUM",
            source_ip=ip_address,
            actor=staff_actor,
            description=f"Check-out attempted with unpaid balance of {booking.balance_due} SAR.",
        )
        raise ValueError(
            f"ممنوع إتمام المغادرة (Forced Business Logic): يوجد رصيد مستحق غير مسدد قدره {booking.balance_due} SAR."
        )

    with transaction.atomic():
        booking.status = Booking.Status.CHECKED_OUT
        booking.checked_out_at = timezone.now()
        booking.save(update_fields=["status", "checked_out_at"])

        booking.room.status = (
            next_room_status
            if next_room_status in {Room.Status.AVAILABLE, Room.Status.MAINTENANCE}
            else Room.Status.AVAILABLE
        )
        booking.room.save(update_fields=["status"])

        # Immediate revocation of all smart lock tokens
        now = timezone.now()
        active_tokens = SmartLockToken.objects.filter(booking=booking, is_revoked=False)
        for tok in active_tokens:
            SmartLockHardwareAdapter.dispatch_revoke_command(booking.room.room_number, tok.nfc_uid)
        active_tokens.update(is_revoked=True, revoked_at=now, revoked_reason="Auto-revoked on Check-Out")

        AuditLog.record(
            actor=staff_actor,
            action="GUEST_CHECKED_OUT_AND_LOCKS_REVOKED",
            resource=f"Booking:{booking.booking_ref}",
            status="SUCCESS",
            ip_address=ip_address,
            details={"room": booking.room.room_number},
        )
        return booking


def verify_smart_lock_unlock(
    *,
    room: Room,
    qr_or_nfc: str,
    actor: Optional[User],
    ip_address: str = "127.0.0.1",
) -> tuple[bool, str]:
    """Verify QR/NFC door unlock attempt and record immutable SmartLockLog."""
    code = (qr_or_nfc or "").strip()
    token = SmartLockToken.objects.filter(qr_payload=code).first() or SmartLockToken.objects.filter(nfc_uid=code).first()

    if not token:
        SmartLockLog.objects.create(room=room, actor=actor, attempt_result="DENIED_INVALID_KEY", ip_address=ip_address)
        SecureEntityFactory.create_security_alert(
            title=f"Invalid Smart Lock Key Probe on Room {room.room_number}",
            category="Smart Lock Tampering",
            severity="HIGH",
            source_ip=ip_address,
            actor=actor,
            description=f"Unrecognized QR/NFC token presented at Room {room.room_number}.",
        )
        return False, "مفتاح غير صالح — تم تسجيل محاولة الفتح ورفع تنبيه أمني."

    if token.room_id != room.pk:
        SmartLockLog.objects.create(room=room, token=token, actor=actor, attempt_result="DENIED_WRONG_ROOM", ip_address=ip_address)
        return False, "المفتاح لا يطابق هذه الغرفة."

    if token.is_revoked:
        SmartLockLog.objects.create(room=room, token=token, actor=actor, attempt_result="DENIED_REVOKED", ip_address=ip_address)
        return False, "تم إلغاء صلاحية هذا المفتاح بعد المغادرة (Revoked)."

    if token.expires_at <= timezone.now():
        SmartLockLog.objects.create(room=room, token=token, actor=actor, attempt_result="DENIED_EXPIRED", ip_address=ip_address)
        return False, "انتهت الصلاحية الزمنية للمفتاح الذكي (Expired)."

    if token.booking.status != Booking.Status.CHECKED_IN:
        SmartLockLog.objects.create(room=room, token=token, actor=actor, attempt_result="DENIED_NOT_CHECKED_IN", ip_address=ip_address)
        return False, "الحجز غير مسكن حالياً."

    SmartLockHardwareAdapter.dispatch_unlock_command(room.room_number, token.nfc_uid)
    SmartLockLog.objects.create(room=room, token=token, actor=actor, attempt_result="GRANTED", ip_address=ip_address)
    AuditLog.record(
        actor=actor,
        action="SMART_LOCK_UNLOCKED",
        resource=f"Room:{room.room_number}",
        status="SUCCESS",
        ip_address=ip_address,
        details={"nfc_uid": token.nfc_uid},
    )
    return True, f"تم فتح باب الغرفة {room.room_number} بنجاح ({token.nfc_uid})."


@transaction.atomic
def create_restaurant_order(
    *,
    booking: Booking,
    menu_item: MenuItem,
    quantity: int,
    ordered_by: User,
    service_mode: str = RestaurantOrder.Mode.ROOM_SERVICE,
    ip_address: str = "127.0.0.1",
) -> RestaurantOrder:
    """Subsystem 3: Deduct inventory, compute server price, and automatically link to guest folio."""
    if booking.status != Booking.Status.CHECKED_IN:
        raise ValueError("لا يمكن تسجيل طلب على غرفة غير مسكنة حالياً.")
    if quantity <= 0 or quantity > 20:
        raise ValueError("الكمية يجب أن تكون بين 1 و 20.")
    if not menu_item.is_available or menu_item.stock_qty < quantity:
        raise ValueError("الكمية المطلوبة غير متوفرة في المخزون.")

    # Atomic stock deduction
    MenuItem.objects.filter(pk=menu_item.pk).update(stock_qty=F("stock_qty") - quantity)
    line_total = (menu_item.price * Decimal(quantity)).quantize(Decimal("0.01"))

    order = RestaurantOrder.objects.create(
        booking=booking,
        ordered_by=ordered_by,
        service_mode=service_mode,
        total_amount=line_total,
        posted_to_folio=True,
    )
    RestaurantOrderItem.objects.create(
        order=order,
        menu_item=menu_item,
        quantity=quantity,
        unit_price=menu_item.price,
        line_total=line_total,
    )

    booking.services_total = (booking.services_total + line_total).quantize(Decimal("0.01"))
    recalculate_booking_totals(booking)

    AuditLog.record(
        actor=ordered_by,
        action="RESTAURANT_ORDER_POSTED",
        resource=f"Order:{order.order_ref}",
        status="SUCCESS",
        ip_address=ip_address,
        details={"booking": booking.booking_ref, "amount": str(line_total), "mode": service_mode},
    )
    return order


@transaction.atomic
def create_additional_service_booking(
    *,
    booking: Booking,
    service: AdditionalServiceCatalog,
    quantity: int,
    scheduled_for: str,
    requested_by: User,
    notes: str = "",
    ip_address: str = "127.0.0.1",
) -> AdditionalServiceBooking:
    """Subsystem 4: Book Laundry/Jacuzzi/Transport/Entertainment and auto-post to guest folio."""
    if booking.status not in {Booking.Status.CONFIRMED, Booking.Status.CHECKED_IN}:
        raise ValueError("الحجز غير نشط لإضافة خدمات.")
    if quantity <= 0 or quantity > 10:
        raise ValueError("الكمية غير صالحة.")

    total_price = (service.unit_price * Decimal(quantity)).quantize(Decimal("0.01"))
    svc_booking = AdditionalServiceBooking.objects.create(
        booking=booking,
        service=service,
        requested_by=requested_by,
        quantity=quantity,
        scheduled_for=scheduled_for[:80] or "Today 18:00",
        total_price=total_price,
        notes=notes[:200],
    )

    booking.services_total = (booking.services_total + total_price).quantize(Decimal("0.01"))
    recalculate_booking_totals(booking)

    AuditLog.record(
        actor=requested_by,
        action="ADDITIONAL_SERVICE_BILLED",
        resource=f"Booking:{booking.booking_ref}",
        status="SUCCESS",
        ip_address=ip_address,
        details={"service": service.name, "amount": str(total_price)},
    )
    return svc_booking
