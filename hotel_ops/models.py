"""Hotel Operations Models with DB-level CheckConstraints and PCI-DSS Compliance."""
from __future__ import annotations

from decimal import Decimal
import uuid

from django.conf import settings
from django.db import models
from django.db.models import F, Q
from django.utils import timezone

from security_suite.crypto import get_crypto_engine


class SiteSettings(models.Model):
    """Global site branding & hotel configuration editable exclusively by System Admin."""

    hotel_name_ar = models.CharField(max_length=120, default="إيجيس بالاس")
    hotel_name_en = models.CharField(max_length=120, default="Aegis Palace")
    tagline = models.CharField(max_length=160, default="الضيافة الملكية والأمن السيبراني المتكامل")
    hero_title = models.CharField(max_length=200, default="فخامة الضيافة الملكية مع حماية سيبرانية شاملة")
    hero_subtitle = models.TextField(
        default="نظام إدارة فندقي متكامل مبني وفق منهجية Secure SDLC، يجمع بين الحجز الآمن، الأقفال الذكية، نقاط البيع، والتحكم الصارم بالصلاحيات."
    )
    contact_email = models.EmailField(default="concierge@aegispalace.sa")
    contact_phone = models.CharField(max_length=40, default="+966 11 800 2026")
    footer_text = models.CharField(
        max_length=220,
        default="Aegis Palace Secure Hotel Management System © 2026 — Secure SDLC • OWASP Top 10 • PCI-DSS",
    )
    vat_percent = models.DecimalField(max_digits=5, decimal_places=2, default=Decimal("15.00"))
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Site Settings"

    @classmethod
    def get_solo(cls) -> "SiteSettings":
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj


class Room(models.Model):
    """Subsystem 2: Hotel room inventory & real-time state."""

    class RoomType(models.TextChoices):
        STANDARD = "STANDARD", "غرفة فاخرة قياسية | Deluxe King"
        DELUXE = "DELUXE", "جناح تنفيذي | Executive Suite"
        SUITE = "SUITE", "جناح بانورامي | Panoramic Suite"
        ROYAL = "ROYAL", "الجناح الملكي | Royal Penthouse"

    class Status(models.TextChoices):
        AVAILABLE = "AVAILABLE", "متاحة | Available"
        OCCUPIED = "OCCUPIED", "مشغولة | Occupied"
        MAINTENANCE = "MAINTENANCE", "صيانة | Maintenance"

    room_number = models.CharField(max_length=10, unique=True)
    room_type = models.CharField(max_length=20, choices=RoomType.choices, default=RoomType.STANDARD)
    floor = models.PositiveSmallIntegerField(default=1)
    nightly_rate = models.DecimalField(max_digits=10, decimal_places=2)
    capacity = models.PositiveSmallIntegerField(default=2)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.AVAILABLE, db_index=True)
    amenities = models.CharField(max_length=255, default="Wi-Fi 6E, Smart Lock NFC/QR, Espresso Bar, Sea View")
    description = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["room_number"]
        constraints = [
            models.CheckConstraint(condition=Q(nightly_rate__gt=0), name="room_positive_rate"),
            models.CheckConstraint(condition=Q(capacity__gte=1), name="room_positive_capacity"),
        ]

    def __str__(self) -> str:
        return f"Room {self.room_number} ({self.get_room_type_display()})"


class PromoCode(models.Model):
    """Subsystem 1: Discounts and promotional campaigns."""

    code = models.CharField(max_length=32, unique=True)
    description = models.CharField(max_length=160)
    discount_percent = models.PositiveSmallIntegerField()
    valid_until = models.DateField()
    max_uses = models.PositiveIntegerField(default=100)
    times_used = models.PositiveIntegerField(default=0)
    is_active = models.BooleanField(default=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=Q(discount_percent__gte=1) & Q(discount_percent__lte=75),
                name="promo_valid_discount_range",
            ),
            models.CheckConstraint(condition=Q(times_used__lte=F("max_uses")), name="promo_usage_within_limit"),
        ]

    def is_valid_now(self) -> bool:
        return self.is_active and self.valid_until >= timezone.localdate() and self.times_used < self.max_uses

    def __str__(self) -> str:
        return f"{self.code} (-{self.discount_percent}%)"


class Booking(models.Model):
    """Subsystem 1 & 2: Room Reservation with server-calculated folio & forced business logic."""

    class Channel(models.TextChoices):
        ONLINE = "ONLINE", "حجز إلكتروني | Online Portal"
        PHONE = "PHONE", "حجز هاتفي | Phone Desk"

    class Status(models.TextChoices):
        CONFIRMED = "CONFIRMED", "مؤكد | Confirmed"
        CHECKED_IN = "CHECKED_IN", "تم التسكين | Checked-In"
        CHECKED_OUT = "CHECKED_OUT", "تمت المغادرة | Checked-Out"
        CANCELLED = "CANCELLED", "ملغي | Cancelled"

    booking_ref = models.CharField(max_length=20, unique=True, editable=False)
    guest = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="bookings")
    room = models.ForeignKey(Room, on_delete=models.PROTECT, related_name="bookings")
    channel = models.CharField(max_length=16, choices=Channel.choices, default=Channel.ONLINE)
    check_in_date = models.DateField()
    check_out_date = models.DateField()
    promo_code = models.ForeignKey(PromoCode, null=True, blank=True, on_delete=models.SET_NULL)

    # All monetary fields strictly computed server-side
    room_subtotal = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))
    discount_amount = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))
    tax_amount = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))
    services_total = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))
    total_amount = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))
    paid_amount = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))

    status = models.CharField(max_length=16, choices=Status.choices, default=Status.CONFIRMED, db_index=True)
    special_requests = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    checked_in_at = models.DateTimeField(null=True, blank=True)
    checked_out_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.CheckConstraint(condition=Q(check_out_date__gt=F("check_in_date")), name="booking_valid_dates"),
            models.CheckConstraint(condition=Q(total_amount__gte=0), name="booking_non_negative_total"),
            models.CheckConstraint(condition=Q(paid_amount__gte=0), name="booking_non_negative_paid"),
        ]

    def save(self, *args, **kwargs):
        if not self.booking_ref:
            self.booking_ref = f"AEG-{uuid.uuid4().hex[:8].upper()}"
        super().save(*args, **kwargs)

    @property
    def nights(self) -> int:
        return max(1, (self.check_out_date - self.check_in_date).days)

    @property
    def balance_due(self) -> Decimal:
        return max(Decimal("0.00"), (self.total_amount - self.paid_amount).quantize(Decimal("0.01")))

    def __str__(self) -> str:
        return f"{self.booking_ref} - Room {self.room.room_number}"


class Invoice(models.Model):
    """Subsystem 1: PCI-DSS Compliant Electronic Invoice with HMAC-SHA256 Digital Signature."""

    class Status(models.TextChoices):
        PENDING = "PENDING", "بانتظار الدفع | Pending"
        PARTIAL = "PARTIAL", "مدفوع جزئياً | Partial"
        PAID = "PAID", "مدفوعة بالكامل | Paid"

    invoice_number = models.CharField(max_length=24, unique=True, editable=False)
    booking = models.OneToOneField(Booking, on_delete=models.CASCADE, related_name="invoice")
    total_amount = models.DecimalField(max_digits=10, decimal_places=2)
    paid_amount = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)

    # PCI-DSS: Store only provider ref, card brand, last4, and tokenized vault ID (NEVER CVV or PAN)
    payment_provider = models.CharField(max_length=24, blank=True, default="")
    transaction_ref = models.CharField(max_length=64, blank=True, default="")
    card_brand = models.CharField(max_length=24, blank=True, default="")
    card_last4 = models.CharField(max_length=4, blank=True, default="")
    payment_token = models.CharField(max_length=64, blank=True, default="")

    digital_signature = models.CharField(max_length=64, blank=True, default="")
    issued_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def save(self, *args, **kwargs):
        if not self.invoice_number:
            self.invoice_number = f"INV-{uuid.uuid4().hex[:8].upper()}"
        crypto = get_crypto_engine()
        canonical = f"{self.invoice_number}|B{self.booking_id}|{Decimal(self.total_amount):.2f}|{self.status}"
        self.digital_signature = crypto.sign_payload(canonical)
        super().save(*args, **kwargs)

    def verify_signature(self) -> bool:
        crypto = get_crypto_engine()
        canonical = f"{self.invoice_number}|B{self.booking_id}|{Decimal(self.total_amount):.2f}|{self.status}"
        return crypto.verify_signature(canonical, self.digital_signature)


class SmartLockToken(models.Model):
    """Subsystem 2: Time-limited QR & NFC Digital Room Keys with instant revocation."""

    booking = models.ForeignKey(Booking, on_delete=models.CASCADE, related_name="lock_tokens")
    room = models.ForeignKey(Room, on_delete=models.CASCADE, related_name="lock_tokens")
    token_hash = models.CharField(max_length=64, unique=True)
    qr_payload = models.CharField(max_length=255)
    nfc_uid = models.CharField(max_length=32)
    issued_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    is_revoked = models.BooleanField(default=False, db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_reason = models.CharField(max_length=120, blank=True, default="")

    class Meta:
        ordering = ["-issued_at"]

    def is_valid_now(self) -> bool:
        return (not self.is_revoked) and (self.expires_at > timezone.now()) and (self.booking.status == Booking.Status.CHECKED_IN)


class SmartLockLog(models.Model):
    """Subsystem 2: Immutable log of every door unlock attempt (granted or denied)."""

    room = models.ForeignKey(Room, on_delete=models.CASCADE, related_name="lock_logs")
    token = models.ForeignKey(SmartLockToken, null=True, blank=True, on_delete=models.SET_NULL)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    attempt_result = models.CharField(max_length=40)
    ip_address = models.GenericIPAddressField(null=True, blank=True, default="127.0.0.1")
    attempted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-attempted_at"]


class MenuItem(models.Model):
    """Subsystem 3: Restaurant & Buffet Menu + Inventory Management."""

    class Category(models.TextChoices):
        BUFFET = "BUFFET", "البوفيه المفتوح | Grand Buffet"
        MAIN = "MAIN", "أطباق رئيسية | Fine Dining"
        BEVERAGE = "BEVERAGE", "مشروبات | Beverages"
        DESSERT = "DESSERT", "حلويات | Patisserie"

    name = models.CharField(max_length=120)
    name_ar = models.CharField(max_length=120)
    category = models.CharField(max_length=20, choices=Category.choices, default=Category.MAIN)
    price = models.DecimalField(max_digits=8, decimal_places=2)
    stock_qty = models.PositiveIntegerField(default=50)
    is_available = models.BooleanField(default=True)

    class Meta:
        ordering = ["category", "name"]
        constraints = [
            models.CheckConstraint(condition=Q(price__gt=0), name="menu_positive_price"),
            models.CheckConstraint(condition=Q(stock_qty__gte=0), name="menu_non_negative_stock"),
        ]

    def __str__(self) -> str:
        return f"{self.name_ar} / {self.name} ({self.price} SAR)"


class RestaurantOrder(models.Model):
    """Subsystem 3: Room Service & POS Orders automatically linked to Guest Folio."""

    class Mode(models.TextChoices):
        ROOM_SERVICE = "ROOM_SERVICE", "خدمة الغرف | Room Service"
        POS = "POS", "نقطة بيع المطعم | Restaurant POS"

    order_ref = models.CharField(max_length=20, unique=True, editable=False)
    booking = models.ForeignKey(Booking, on_delete=models.CASCADE, related_name="restaurant_orders")
    ordered_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    service_mode = models.CharField(max_length=16, choices=Mode.choices, default=Mode.ROOM_SERVICE)
    total_amount = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal("0.00"))
    posted_to_folio = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if not self.order_ref:
            self.order_ref = f"POS-{uuid.uuid4().hex[:6].upper()}"
        super().save(*args, **kwargs)


class RestaurantOrderItem(models.Model):
    order = models.ForeignKey(RestaurantOrder, on_delete=models.CASCADE, related_name="items")
    menu_item = models.ForeignKey(MenuItem, on_delete=models.PROTECT)
    quantity = models.PositiveSmallIntegerField(default=1)
    unit_price = models.DecimalField(max_digits=8, decimal_places=2)
    line_total = models.DecimalField(max_digits=10, decimal_places=2)


class AdditionalServiceCatalog(models.Model):
    """Subsystem 4: Laundry, Jacuzzi/Spa, Transport & Tours, Entertainment."""

    class Category(models.TextChoices):
        LAUNDRY = "LAUNDRY", "خدمة المغاسل | Laundry Service"
        JACUZZI = "JACUZZI", "الجاكوزي والسبا | Jacuzzi & Spa"
        TRANSPORT = "TRANSPORT", "النقل والرحلات | Transport & Tours"
        ENTERTAINMENT = "ENTERTAINMENT", "الخدمات الترفيهية | Entertainment"

    name = models.CharField(max_length=120)
    name_ar = models.CharField(max_length=120)
    category = models.CharField(max_length=20, choices=Category.choices)
    unit_price = models.DecimalField(max_digits=8, decimal_places=2)
    duration_label = models.CharField(max_length=60, default="Per Request")
    is_active = models.BooleanField(default=True)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=Q(unit_price__gt=0), name="service_positive_price"),
        ]

    def __str__(self) -> str:
        return f"{self.name_ar} ({self.unit_price} SAR)"


class AdditionalServiceBooking(models.Model):
    """Subsystem 4: Guest additional service request automatically billed to guest folio."""

    booking = models.ForeignKey(Booking, on_delete=models.CASCADE, related_name="additional_services")
    service = models.ForeignKey(AdditionalServiceCatalog, on_delete=models.PROTECT)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    quantity = models.PositiveSmallIntegerField(default=1)
    scheduled_for = models.CharField(max_length=80, default="Today 18:00")
    total_price = models.DecimalField(max_digits=10, decimal_places=2)
    notes = models.CharField(max_length=200, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
