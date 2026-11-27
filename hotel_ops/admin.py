from django.contrib import admin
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


@admin.register(Room)
class RoomAdmin(admin.ModelAdmin):
    list_display = ("room_number", "room_type", "floor", "nightly_rate", "capacity", "status")
    list_filter = ("status", "room_type", "floor")
    search_fields = ("room_number", "description", "amenities")
    list_editable = ("status", "nightly_rate")


@admin.register(PromoCode)
class PromoCodeAdmin(admin.ModelAdmin):
    list_display = ("code", "discount_percent", "valid_until", "times_used", "max_uses", "is_active")
    list_filter = ("is_active",)
    search_fields = ("code", "description")


@admin.register(Booking)
class BookingAdmin(admin.ModelAdmin):
    list_display = ("booking_ref", "guest", "room", "channel", "check_in_date", "check_out_date", "total_amount", "paid_amount", "status")
    list_filter = ("status", "channel", "check_in_date")
    search_fields = ("booking_ref", "guest__username", "room__room_number")
    readonly_fields = ("booking_ref", "created_at", "checked_in_at", "checked_out_at")


@admin.register(Invoice)
class InvoiceAdmin(admin.ModelAdmin):
    list_display = ("invoice_number", "booking", "total_amount", "paid_amount", "status", "payment_provider", "card_last4", "issued_at")
    list_filter = ("status", "payment_provider")
    search_fields = ("invoice_number", "booking__booking_ref", "transaction_ref")
    readonly_fields = ("invoice_number", "digital_signature", "issued_at", "updated_at")


@admin.register(SmartLockToken)
class SmartLockTokenAdmin(admin.ModelAdmin):
    list_display = ("nfc_uid", "room", "booking", "expires_at", "is_revoked")
    list_filter = ("is_revoked", "room")
    readonly_fields = ("token_hash", "qr_payload", "issued_at", "revoked_at")


@admin.register(SmartLockLog)
class SmartLockLogAdmin(admin.ModelAdmin):
    list_display = ("attempted_at", "room", "actor", "attempt_result", "ip_address")
    list_filter = ("attempt_result", "room")
    readonly_fields = ("room", "token", "actor", "attempt_result", "ip_address", "attempted_at")


@admin.register(MenuItem)
class MenuItemAdmin(admin.ModelAdmin):
    list_display = ("name_ar", "name", "category", "price", "stock_qty", "is_available")
    list_filter = ("category", "is_available")
    search_fields = ("name", "name_ar")
    list_editable = ("price", "stock_qty", "is_available")


class RestaurantOrderItemInline(admin.TabularInline):
    model = RestaurantOrderItem
    extra = 0
    readonly_fields = ("menu_item", "quantity", "unit_price", "line_total")


@admin.register(RestaurantOrder)
class RestaurantOrderAdmin(admin.ModelAdmin):
    list_display = ("order_ref", "booking", "service_mode", "total_amount", "posted_to_folio", "created_at")
    list_filter = ("service_mode", "posted_to_folio")
    inlines = [RestaurantOrderItemInline]


@admin.register(AdditionalServiceCatalog)
class AdditionalServiceCatalogAdmin(admin.ModelAdmin):
    list_display = ("name_ar", "category", "unit_price", "duration_label", "is_active")
    list_filter = ("category", "is_active")
    list_editable = ("unit_price", "is_active")


@admin.register(AdditionalServiceBooking)
class AdditionalServiceBookingAdmin(admin.ModelAdmin):
    list_display = ("booking", "service", "quantity", "scheduled_for", "total_price", "created_at")
    list_filter = ("service__category",)
