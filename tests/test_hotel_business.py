"""Functional & Database Constraint Tests across all 6 Hotel Subsystems."""
from datetime import timedelta
from decimal import Decimal

from django.db import IntegrityError, transaction
from django.utils import timezone
import pytest

from hotel_ops.models import AdditionalServiceCatalog, Booking, MenuItem, PromoCode, Room
from hotel_ops.services import (
    cancel_booking,
    check_in_guest,
    create_additional_service_booking,
    create_restaurant_order,
    create_secure_booking,
    verify_smart_lock_unlock,
)
from security_suite.models import User, WorkShift
from security_suite.patterns.singleton import DatabaseConnectionManager, SecurityConfigVault


@pytest.mark.django_db
def test_singleton_pattern_identity_and_db_health():
    v1 = SecurityConfigVault()
    v2 = SecurityConfigVault()
    assert v1 is v2
    assert DatabaseConnectionManager().check_health()["status"] == "healthy"


@pytest.mark.django_db
def test_promo_code_and_additional_services_billing():
    today = timezone.localdate()
    guest = User.objects.create_user(username="vip_g", password="Strong@Password123", role=User.Role.GUEST)
    staff = User.objects.create_user(username="staff_r", password="Strong@Password123", role=User.Role.RECEPTIONIST)
    room = Room.objects.create(room_number="601", room_type=Room.RoomType.DELUXE, nightly_rate=Decimal("1000.00"))
    PromoCode.objects.create(code="SAVE10", description="10% off", discount_percent=10, valid_until=today + timedelta(days=10))
    svc = AdditionalServiceCatalog.objects.create(
        name="Jacuzzi", name_ar="جاكوزي", category=AdditionalServiceCatalog.Category.JACUZZI, unit_price=Decimal("200.00")
    )

    booking = create_secure_booking(
        guest=guest,
        room=room,
        check_in_date=today,
        check_out_date=today + timedelta(days=2),
        promo_code_str="SAVE10",
    )
    assert booking.room_subtotal == Decimal("2000.00")
    assert booking.discount_amount == Decimal("200.00")

    token = check_in_guest(booking=booking, staff_actor=staff)
    ok, _ = verify_smart_lock_unlock(room=room, qr_or_nfc=token.qr_payload, actor=guest)
    assert ok is True

    create_additional_service_booking(booking=booking, service=svc, quantity=1, scheduled_for="19:00", requested_by=guest)
    booking.refresh_from_db()
    assert booking.services_total == Decimal("200.00")


@pytest.mark.django_db
def test_db_check_constraints_and_shifts():
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Room.objects.create(room_number="999", nightly_rate=Decimal("-50.00"))

    staff = User.objects.create_user(username="shift_user", password="Strong@Password123", role=User.Role.RESTAURANT_STAFF)
    shift = WorkShift.objects.create(staff=staff, shift_type=WorkShift.ShiftType.EVENING, station="POS")
    assert shift.is_active is True


@pytest.mark.django_db
def test_booking_cancellation_before_checkin():
    today = timezone.localdate()
    guest = User.objects.create_user(username="cancel_g", password="Strong@Password123", role=User.Role.GUEST)
    room = Room.objects.create(room_number="602", room_type=Room.RoomType.STANDARD, nightly_rate=Decimal("500.00"))
    booking = create_secure_booking(
        guest=guest,
        room=room,
        check_in_date=today,
        check_out_date=today + timedelta(days=1),
    )
    cancel_booking(booking=booking, actor=guest)
    booking.refresh_from_db()
    assert booking.status == Booking.Status.CANCELLED
