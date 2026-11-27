"""Hotel Operations Views covering all 6 Subsystems + Executive Reporting Dashboard."""
from __future__ import annotations

import base64
import csv
from decimal import Decimal
from io import BytesIO

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Sum
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
import qrcode

from security_suite.models import AuditLog, SecurityAlert, User
from security_suite.patterns.proxy import SensitiveResourceProxy
from security_suite.permissions import get_client_ip, require_roles

from .forms import (
    AdditionalServiceManageForm,
    BookingCreateForm,
    MenuItemManageForm,
    PaymentForm,
    PromoCodeManageForm,
    RoomManageForm,
    SiteSettingsForm,
)
from .models import (
    AdditionalServiceBooking,
    AdditionalServiceCatalog,
    Booking,
    Invoice,
    MenuItem,
    PromoCode,
    RestaurantOrder,
    Room,
    SiteSettings,
    SmartLockLog,
    SmartLockToken,
)
from .services import (
    cancel_booking,
    check_in_guest,
    check_out_guest,
    create_additional_service_booking,
    create_restaurant_order,
    create_secure_booking,
    process_booking_payment,
    verify_smart_lock_unlock,
)


def _safe_int(raw_val, default: int | None = None) -> int | None:
    try:
        return int(str(raw_val).strip())
    except (ValueError, TypeError):
        return default


def _render_qr_base64(payload: str) -> str:
    img = qrcode.make(payload)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _csv_safe_cell(val: object) -> str:
    """Neutralize CSV formula injection (OWASP CSV Injection defense)."""
    s = str(val or "")
    return f"'{s}" if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def home_view(request: HttpRequest) -> HttpResponse:
    rooms = Room.objects.all()[:4]
    stats = {
        "total_rooms": Room.objects.count(),
        "available_rooms": Room.objects.filter(status=Room.Status.AVAILABLE).count(),
        "active_guests": Booking.objects.filter(status=Booking.Status.CHECKED_IN).count(),
        "security_events": AuditLog.objects.count(),
    }
    return render(request, "home.html", {"rooms": rooms, "stats": stats})


def rooms_booking_view(request: HttpRequest) -> HttpResponse:
    """Subsystem 1: Room Catalog & Online/Phone Booking."""
    ip = get_client_ip(request)
    rooms = Room.objects.all()
    promos = PromoCode.objects.filter(is_active=True)

    if request.method == "POST":
        if not request.user.is_authenticated:
            messages.warning(request, "يرجى تسجيل الدخول لإتمام الحجز.")
            return redirect("login")

        form = BookingCreateForm(request.POST)
        submitted_price_raw = request.POST.get("client_price")
        submitted_price = None
        if submitted_price_raw:
            try:
                submitted_price = Decimal(submitted_price_raw)
            except Exception:
                submitted_price = Decimal("-1")

        if form.is_valid():
            room = get_object_or_404(Room, pk=form.cleaned_data["room_id"])
            try:
                booking = create_secure_booking(
                    guest=request.user,
                    room=room,
                    check_in_date=form.cleaned_data["check_in_date"],
                    check_out_date=form.cleaned_data["check_out_date"],
                    channel=form.cleaned_data["channel"],
                    promo_code_str=form.cleaned_data.get("promo_code", ""),
                    special_requests=form.cleaned_data.get("special_requests", ""),
                    ip_address=ip,
                    submitted_client_price=submitted_price,
                )
                messages.success(
                    request,
                    f"تم تأكيد الحجز {booking.booking_ref} بمبلغ إجمالي محسوب من الخادم {booking.total_amount} SAR.",
                )
                return redirect("my_bookings")
            except ValueError as exc:
                messages.error(request, str(exc))
        else:
            messages.error(request, "يرجى التحقق من تواريخ الحجز والبيانات المدخلة.")

    return render(request, "booking/rooms.html", {"rooms": rooms, "promos": promos})


@login_required
def my_bookings_view(request: HttpRequest) -> HttpResponse:
    """Guest portal: Bookings, PCI-DSS Tokenized Payment, Smart Lock QR/NFC & Invoice."""
    ip = get_client_ip(request)
    if request.user.role in {"ADMIN", "MANAGER", "RECEPTIONIST"}:
        bookings = Booking.objects.select_related("room", "guest", "invoice").all()[:30]
    else:
        bookings = Booking.objects.select_related("room", "guest", "invoice").filter(guest=request.user)

    if request.method == "POST":
        action = request.POST.get("action", "pay")
        booking_pk = _safe_int(request.POST.get("booking_id"))
        if booking_pk is None:
            messages.error(request, "معرف الحجز غير صالح.")
            return redirect("my_bookings")
        booking = get_object_or_404(Booking, pk=booking_pk)
        proxy = SensitiveResourceProxy(request.user, ip)
        proxy.authorize_booking_access(booking)

        if action == "cancel":
            try:
                cancel_booking(booking=booking, actor=request.user, ip_address=ip)
                messages.info(request, f"تم إلغاء الحجز {booking.booking_ref} بنجاح.")
            except ValueError as exc:
                messages.error(request, str(exc))
            return redirect("my_bookings")

        form = PaymentForm(request.POST)
        if form.is_valid():
            try:
                invoice = process_booking_payment(
                    booking=booking,
                    actor=request.user,
                    provider=form.cleaned_data["provider"],
                    card_number=form.cleaned_data["card_number"],
                    exp_month=form.cleaned_data["exp_month"],
                    exp_year=form.cleaned_data["exp_year"],
                    cvv=form.cleaned_data["cvv"],
                    amount=form.cleaned_data.get("amount"),
                    ip_address=ip,
                )
                messages.success(
                    request,
                    f"تم الدفع الآمن بنجاح عبر {invoice.payment_provider} (المرجع: {invoice.transaction_ref}) — لم يتم تخزين CVV.",
                )
                return redirect("my_bookings")
            except ValueError as exc:
                messages.error(request, str(exc))
        else:
            messages.error(request, "بيانات البطاقة غير صالحة. يرجى التأكد من الرقم وتاريخ الانتهاء وCVV.")

    for b in bookings:
        active_tok = b.lock_tokens.filter(is_revoked=False).first() if b.status == Booking.Status.CHECKED_IN else None
        b.active_lock_token = active_tok
        b.active_qr_b64 = _render_qr_base64(active_tok.qr_payload) if active_tok else ""

    return render(request, "booking/my_bookings.html", {"bookings": bookings})


@login_required
def invoice_detail_view(request: HttpRequest, booking_id: int) -> HttpResponse:
    ip = get_client_ip(request)
    booking = get_object_or_404(Booking.objects.select_related("room", "guest", "invoice"), pk=booking_id)
    proxy = SensitiveResourceProxy(request.user, ip)
    proxy.authorize_booking_access(booking)
    guest_profile = proxy.get_guest_profile(booking.guest)
    invoice = booking.invoice
    signature_ok = invoice.verify_signature()
    return render(
        request,
        "booking/invoice_detail.html",
        {
            "booking": booking,
            "invoice": invoice,
            "signature_ok": signature_ok,
            "guest_profile": guest_profile,
        },
    )


@login_required
@require_roles({"ADMIN", "MANAGER", "RECEPTIONIST", "SECURITY_OFFICER", "HOUSEKEEPING"})
def frontdesk_view(request: HttpRequest) -> HttpResponse:
    """Subsystem 2: Check-In / Check-Out (Forced Business Logic), Room State, Smart Lock QR/NFC."""
    ip = get_client_ip(request)

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "check_in":
            bpk = _safe_int(request.POST.get("booking_id"))
            if bpk is None:
                messages.error(request, "معرف الحجز غير صالح.")
                return redirect("frontdesk")
            booking = get_object_or_404(Booking, pk=bpk)
            try:
                token = check_in_guest(booking=booking, staff_actor=request.user, ip_address=ip)
                messages.success(request, f"تم تسكين {booking.guest.username} في الغرفة {booking.room.room_number} وإصدار مفتاح {token.nfc_uid}.")
            except ValueError as exc:
                messages.error(request, str(exc))
            return redirect("frontdesk")

        if action == "check_out":
            bpk = _safe_int(request.POST.get("booking_id"))
            if bpk is None:
                messages.error(request, "معرف الحجز غير صالح.")
                return redirect("frontdesk")
            booking = get_object_or_404(Booking, pk=bpk)
            next_status = request.POST.get("next_room_status", Room.Status.AVAILABLE)
            try:
                check_out_guest(booking=booking, staff_actor=request.user, next_room_status=next_status, ip_address=ip)
                messages.success(request, f"تمت المغادرة بنجاح للغرفة {booking.room.room_number} وتم إلغاء المفاتيح الذكية فوراً.")
            except ValueError as exc:
                messages.error(request, str(exc))
            return redirect("frontdesk")

        if action == "room_status":
            rpk = _safe_int(request.POST.get("room_id"))
            if rpk is None:
                messages.error(request, "معرف الغرفة غير صالح.")
                return redirect("frontdesk")
            room = get_object_or_404(Room, pk=rpk)
            new_status = request.POST.get("status")
            if new_status in dict(Room.Status.choices):
                room.status = new_status
                room.save(update_fields=["status"])
                AuditLog.record(
                    actor=request.user,
                    action="ROOM_STATUS_UPDATED",
                    resource=f"Room:{room.room_number}",
                    status="SUCCESS",
                    ip_address=ip,
                    details={"status": new_status},
                )
                messages.success(request, f"تم تحديث حالة الغرفة {room.room_number}.")
            return redirect("frontdesk")

        if action == "unlock_test":
            rpk = _safe_int(request.POST.get("room_id"))
            if rpk is None:
                messages.error(request, "معرف الغرفة غير صالح.")
                return redirect("frontdesk")
            room = get_object_or_404(Room, pk=rpk)
            key_code = request.POST.get("key_code", "")
            ok, msg = verify_smart_lock_unlock(room=room, qr_or_nfc=key_code, actor=request.user, ip_address=ip)
            if ok:
                messages.success(request, msg)
            else:
                messages.error(request, msg)
            return redirect("frontdesk")

    rooms = Room.objects.all()
    active_bookings = Booking.objects.select_related("room", "guest").filter(
        status__in=[Booking.Status.CONFIRMED, Booking.Status.CHECKED_IN]
    )
    tokens = SmartLockToken.objects.select_related("room", "booking").all()[:15]
    lock_logs = SmartLockLog.objects.select_related("room", "actor").all()[:20]

    return render(
        request,
        "operations/frontdesk.html",
        {
            "rooms": rooms,
            "active_bookings": active_bookings,
            "tokens": tokens,
            "lock_logs": lock_logs,
            "room_statuses": Room.Status.choices,
        },
    )


@login_required
def restaurant_view(request: HttpRequest) -> HttpResponse:
    """Subsystem 3: Room Service, Restaurant POS, Menu & Inventory, Auto Folio Linking."""
    ip = get_client_ip(request)
    is_staff = request.user.role in {"ADMIN", "MANAGER", "RECEPTIONIST", "RESTAURANT_STAFF"}

    if is_staff:
        eligible_bookings = Booking.objects.select_related("room", "guest").filter(status=Booking.Status.CHECKED_IN)
    else:
        eligible_bookings = Booking.objects.select_related("room", "guest").filter(
            guest=request.user, status=Booking.Status.CHECKED_IN
        )

    if request.method == "POST":
        action = request.POST.get("action", "order")
        if action == "order":
            bpk = _safe_int(request.POST.get("booking_id"))
            mpk = _safe_int(request.POST.get("menu_item_id"))
            qty = _safe_int(request.POST.get("quantity"), 0)
            if bpk is None or mpk is None or qty is None:
                messages.error(request, "مدخلات الطلب غير صالحة (Fail Securely).")
                return redirect("restaurant")
            booking = get_object_or_404(Booking, pk=bpk)
            SensitiveResourceProxy(request.user, ip).authorize_booking_access(booking)
            menu_item = get_object_or_404(MenuItem, pk=mpk)
            mode = request.POST.get("service_mode", RestaurantOrder.Mode.ROOM_SERVICE)
            try:
                order = create_restaurant_order(
                    booking=booking,
                    menu_item=menu_item,
                    quantity=qty,
                    ordered_by=request.user,
                    service_mode=mode,
                    ip_address=ip,
                )
                messages.success(
                    request,
                    f"تم تسجيل الطلب {order.order_ref} ({order.total_amount} SAR) وربطه تلقائياً بحساب الغرفة {booking.room.room_number}.",
                )
                return redirect("restaurant")
            except ValueError as exc:
                messages.error(request, str(exc))

        elif action == "restock" and is_staff:
            mpk = _safe_int(request.POST.get("menu_item_id"))
            add_qty = _safe_int(request.POST.get("add_qty"), 0)
            if mpk is None or not add_qty or add_qty < 1:
                messages.error(request, "بيانات إعادة التزويد غير صالحة.")
                return redirect("restaurant")
            menu_item = get_object_or_404(MenuItem, pk=mpk)
            menu_item.stock_qty += add_qty
            menu_item.save(update_fields=["stock_qty"])
            messages.success(request, f"تمت إضافة {add_qty} للمخزون ({menu_item.name_ar}).")
            return redirect("restaurant")

    menu_items = MenuItem.objects.all()
    orders = (
        RestaurantOrder.objects.select_related("booking__room", "ordered_by").prefetch_related("items__menu_item")[:20]
        if is_staff
        else RestaurantOrder.objects.select_related("booking__room", "ordered_by")
        .prefetch_related("items__menu_item")
        .filter(booking__guest=request.user)[:20]
    )

    return render(
        request,
        "operations/restaurant.html",
        {
            "menu_items": menu_items,
            "eligible_bookings": eligible_bookings,
            "orders": orders,
            "is_pos_staff": is_staff,
        },
    )


@login_required
def additional_services_view(request: HttpRequest) -> HttpResponse:
    """Subsystem 4: Laundry, Jacuzzi/Spa, Transport & Tours, Entertainment."""
    ip = get_client_ip(request)
    is_staff = request.user.role in {"ADMIN", "MANAGER", "RECEPTIONIST"}

    if is_staff:
        eligible_bookings = Booking.objects.select_related("room", "guest").filter(
            status__in=[Booking.Status.CONFIRMED, Booking.Status.CHECKED_IN]
        )
    else:
        eligible_bookings = Booking.objects.select_related("room", "guest").filter(
            guest=request.user, status__in=[Booking.Status.CONFIRMED, Booking.Status.CHECKED_IN]
        )

    if request.method == "POST":
        bpk = _safe_int(request.POST.get("booking_id"))
        spk = _safe_int(request.POST.get("service_id"))
        qty = _safe_int(request.POST.get("quantity"), 0)
        if bpk is None or spk is None or qty is None:
            messages.error(request, "مدخلات الخدمة الإضافية غير صالحة (Fail Securely).")
            return redirect("additional_services")
        booking = get_object_or_404(Booking, pk=bpk)
        SensitiveResourceProxy(request.user, ip).authorize_booking_access(booking)
        service = get_object_or_404(AdditionalServiceCatalog, pk=spk)
        scheduled_for = request.POST.get("scheduled_for", "Today 18:00")
        notes = request.POST.get("notes", "")
        try:
            svc_booking = create_additional_service_booking(
                booking=booking,
                service=service,
                quantity=qty,
                scheduled_for=scheduled_for,
                requested_by=request.user,
                notes=notes,
                ip_address=ip,
            )
            messages.success(
                request,
                f"تم حجز خدمة '{service.name_ar}' ({svc_booking.total_price} SAR) وإضافتها تلقائياً لفاتورة الحجز {booking.booking_ref}.",
            )
            return redirect("additional_services")
        except ValueError as exc:
            messages.error(request, str(exc))

    catalog = AdditionalServiceCatalog.objects.filter(is_active=True)
    recent_requests = (
        AdditionalServiceBooking.objects.select_related("booking__room", "service")[:20]
        if is_staff
        else AdditionalServiceBooking.objects.select_related("booking__room", "service").filter(
            booking__guest=request.user
        )[:20]
    )

    return render(
        request,
        "operations/services.html",
        {
            "catalog": catalog,
            "eligible_bookings": eligible_bookings,
            "recent_requests": recent_requests,
        },
    )


@login_required
@require_roles({"ADMIN", "MANAGER", "SECURITY_OFFICER"})
def admin_dashboard_view(request: HttpRequest) -> HttpResponse:
    """Subsystem 6: Comprehensive Executive, Financial & Occupancy Reporting Dashboard."""
    total_revenue = Booking.objects.aggregate(total=Sum("paid_amount"))["total"] or Decimal("0.00")
    total_billed = Booking.objects.aggregate(total=Sum("total_amount"))["total"] or Decimal("0.00")
    pending_receivables = max(Decimal("0.00"), total_billed - total_revenue)

    room_counts = dict(Room.objects.values_list("status").annotate(c=Count("id")))
    total_rooms = max(1, Room.objects.count())
    occupied_rooms = room_counts.get(Room.Status.OCCUPIED, 0)
    available_rooms = room_counts.get(Room.Status.AVAILABLE, 0)
    maintenance_rooms = room_counts.get(Room.Status.MAINTENANCE, 0)
    occupancy_rate = round((occupied_rooms / total_rooms) * 100, 1)

    room_revenue = Booking.objects.aggregate(total=Sum("room_subtotal"))["total"] or Decimal("0.00")
    restaurant_revenue = RestaurantOrder.objects.aggregate(total=Sum("total_amount"))["total"] or Decimal("0.00")
    services_revenue = AdditionalServiceBooking.objects.aggregate(total=Sum("total_price"))["total"] or Decimal("0.00")

    rev_sum = max(Decimal("1.00"), room_revenue + restaurant_revenue + services_revenue)
    room_rev_pct = round(float(room_revenue / rev_sum) * 100, 1)
    rest_rev_pct = round(float(restaurant_revenue / rev_sum) * 100, 1)
    svc_rev_pct = round(float(services_revenue / rev_sum) * 100, 1)

    unpaid_checked_in = [
        b for b in Booking.objects.select_related("room", "guest").filter(status=Booking.Status.CHECKED_IN) if b.balance_due > 0
    ]

    return render(
        request,
        "admin_soc/dashboard.html",
        {
            "total_revenue": total_revenue,
            "total_billed": total_billed,
            "pending_receivables": pending_receivables,
            "occupancy_rate": occupancy_rate,
            "occupancy_dash": round(occupancy_rate * 2.513, 1),
            "room_counts": room_counts,
            "available_rooms": available_rooms,
            "occupied_rooms": occupied_rooms,
            "maintenance_rooms": maintenance_rooms,
            "total_rooms": Room.objects.count(),
            "room_revenue": room_revenue,
            "restaurant_revenue": restaurant_revenue,
            "services_revenue": services_revenue,
            "room_rev_pct": room_rev_pct,
            "rest_rev_pct": rest_rev_pct,
            "svc_rev_pct": svc_rev_pct,
            "unpaid_checked_in": unpaid_checked_in,
            "open_alerts": SecurityAlert.objects.filter(is_resolved=False)[:5],
            "total_staff": User.objects.exclude(role=User.Role.GUEST).count(),
            "total_guests": User.objects.filter(role=User.Role.GUEST).count(),
        },
    )


@login_required
@require_roles({"ADMIN", "MANAGER", "SECURITY_OFFICER"})
def export_financial_csv_view(request: HttpRequest) -> HttpResponse:
    """Export sanitized financial report CSV with OWASP CSV Injection neutralization."""
    ip = get_client_ip(request)
    AuditLog.record(
        actor=request.user,
        action="FINANCIAL_REPORT_EXPORTED",
        resource="FinancialCSV",
        status="SUCCESS",
        ip_address=ip,
    )
    response = HttpResponse(content_type="text/csv; charset=utf-8-sig")
    response["Content-Disposition"] = 'attachment; filename="aegis_palace_financial_report.csv"'
    writer = csv.writer(response)
    writer.writerow(["BookingRef", "Room", "GuestUsername", "Channel", "Status", "TotalSAR", "PaidSAR", "BalanceSAR"])
    for b in Booking.objects.select_related("room", "guest").all():
        writer.writerow([
            _csv_safe_cell(b.booking_ref),
            _csv_safe_cell(b.room.room_number),
            _csv_safe_cell(b.guest.username),
            _csv_safe_cell(b.channel),
            _csv_safe_cell(b.status),
            str(b.total_amount),
            str(b.paid_amount),
            str(b.balance_due),
        ])
    return response


def site_context_processor(request: HttpRequest) -> dict:
    """Inject dynamic site branding & configuration into every template."""
    try:
        return {"site_settings": SiteSettings.get_solo()}
    except Exception:
        return {"site_settings": None}


@login_required
@require_roles({"ADMIN"})
def site_control_view(request: HttpRequest) -> HttpResponse:
    """System Admin CMS: Edit site name/branding, and Add/Edit/Delete Rooms, Menu, Promos & Additional Services."""
    ip = get_client_ip(request)
    site_cfg = SiteSettings.get_solo()

    if request.method == "POST":
        action = request.POST.get("action")

        if action == "save_site":
            s_form = SiteSettingsForm(request.POST, instance=site_cfg)
            if s_form.is_valid():
                s_form.save()
                AuditLog.record(
                    actor=request.user,
                    action="SITE_SETTINGS_UPDATED",
                    resource="SiteSettings:1",
                    status="SUCCESS",
                    ip_address=ip,
                    details={"hotel_name_ar": site_cfg.hotel_name_ar, "hotel_name_en": site_cfg.hotel_name_en},
                )
                messages.success(request, "تم تحديث اسم وهوية وإعدادات الموقع بنجاح.")
            else:
                messages.error(request, "تحقق من صحة بيانات إعدادات الموقع.")
            return redirect("site_control")

        elif action == "add_service":
            svc_form = AdditionalServiceManageForm(request.POST)
            if svc_form.is_valid():
                svc = svc_form.save()
                AuditLog.record(actor=request.user, action="SERVICE_ADDED", resource=f"Service:{svc.pk}", status="SUCCESS", ip_address=ip)
                messages.success(request, f"تمت إضافة الخدمة '{svc.name_ar}' بنجاح.")
            else:
                messages.error(request, "بيانات الخدمة غير صالحة.")
            return redirect("site_control")

        elif action == "edit_service":
            svc = get_object_or_404(AdditionalServiceCatalog, pk=request.POST.get("service_id"))
            svc_form = AdditionalServiceManageForm(request.POST, instance=svc)
            if svc_form.is_valid():
                svc_form.save()
                AuditLog.record(actor=request.user, action="SERVICE_UPDATED", resource=f"Service:{svc.pk}", status="SUCCESS", ip_address=ip)
                messages.success(request, f"تم تعديل الخدمة '{svc.name_ar}'.")
            return redirect("site_control")

        elif action == "delete_service":
            svc = get_object_or_404(AdditionalServiceCatalog, pk=request.POST.get("service_id"))
            name = svc.name_ar
            if AdditionalServiceBooking.objects.filter(service=svc).exists():
                svc.is_active = False
                svc.save(update_fields=["is_active"])
                messages.warning(request, f"الخدمة '{name}' مرتبطة بفواتير سابقة — تم تعطيلها وإخفاؤها من الكتالوج للحفاظ على سلامة السجل المالي.")
            else:
                svc.delete()
                messages.success(request, f"تم حذف الخدمة '{name}' نهائياً.")
            AuditLog.record(actor=request.user, action="SERVICE_REMOVED", resource=f"Service:{name}", status="SUCCESS", ip_address=ip)
            return redirect("site_control")

        elif action == "add_room":
            r_form = RoomManageForm(request.POST)
            if r_form.is_valid():
                room = r_form.save()
                AuditLog.record(actor=request.user, action="ROOM_ADDED", resource=f"Room:{room.room_number}", status="SUCCESS", ip_address=ip)
                messages.success(request, f"تمت إضافة الغرفة {room.room_number}.")
            else:
                messages.error(request, "تعذر إضافة الغرفة — تأكد من عدم تكرار رقم الغرفة.")
            return redirect("site_control")

        elif action == "edit_room":
            room = get_object_or_404(Room, pk=request.POST.get("room_id"))
            r_form = RoomManageForm(request.POST, instance=room)
            if r_form.is_valid():
                r_form.save()
                AuditLog.record(actor=request.user, action="ROOM_UPDATED", resource=f"Room:{room.room_number}", status="SUCCESS", ip_address=ip)
                messages.success(request, f"تم تحديث الغرفة {room.room_number}.")
            return redirect("site_control")

        elif action == "delete_room":
            room = get_object_or_404(Room, pk=request.POST.get("room_id"))
            rnum = room.room_number
            if Booking.objects.filter(room=room).exists():
                room.status = Room.Status.MAINTENANCE
                room.save(update_fields=["status"])
                messages.warning(request, f"الغرفة {rnum} مرتبطة بحجوزات — تم تحويلها لحالة الصيانة.")
            else:
                room.delete()
                messages.success(request, f"تم حذف الغرفة {rnum}.")
            AuditLog.record(actor=request.user, action="ROOM_DELETED", resource=f"Room:{rnum}", status="SUCCESS", ip_address=ip)
            return redirect("site_control")

        elif action == "add_menu":
            m_form = MenuItemManageForm(request.POST)
            if m_form.is_valid():
                item = m_form.save()
                AuditLog.record(actor=request.user, action="MENU_ITEM_ADDED", resource=f"Menu:{item.pk}", status="SUCCESS", ip_address=ip)
                messages.success(request, f"تمت إضافة صنف الطعام '{item.name_ar}'.")
            return redirect("site_control")

        elif action == "delete_menu":
            item = get_object_or_404(MenuItem, pk=request.POST.get("menu_id"))
            mname = item.name_ar
            if item.restaurantorderitem_set.exists():
                item.is_available = False
                item.save(update_fields=["is_available"])
                messages.warning(request, f"الصنف '{mname}' مرتبط بطلبات سابقة — تم إخفاؤه من القائمة.")
            else:
                item.delete()
                messages.success(request, f"تم حذف الصنف '{mname}'.")
            AuditLog.record(actor=request.user, action="MENU_ITEM_REMOVED", resource=f"Menu:{mname}", status="SUCCESS", ip_address=ip)
            return redirect("site_control")

        elif action == "add_promo":
            p_form = PromoCodeManageForm(request.POST)
            if p_form.is_valid():
                promo = p_form.save()
                AuditLog.record(actor=request.user, action="PROMO_ADDED", resource=f"Promo:{promo.code}", status="SUCCESS", ip_address=ip)
                messages.success(request, f"تم إنشاء كود الخصم {promo.code}.")
            else:
                messages.error(request, "تعذر إنشاء كود الخصم.")
            return redirect("site_control")

        elif action == "delete_promo":
            promo = get_object_or_404(PromoCode, pk=request.POST.get("promo_id"))
            code = promo.code
            promo.delete()
            AuditLog.record(actor=request.user, action="PROMO_DELETED", resource=f"Promo:{code}", status="SUCCESS", ip_address=ip)
            messages.success(request, f"تم حذف كود الخصم {code}.")
            return redirect("site_control")

    return render(
        request,
        "admin_soc/site_control.html",
        {
            "site_form": SiteSettingsForm(instance=site_cfg),
            "services": AdditionalServiceCatalog.objects.all().order_by("category", "id"),
            "service_categories": AdditionalServiceCatalog.Category.choices,
            "rooms": Room.objects.all(),
            "room_types": Room.RoomType.choices,
            "room_statuses": Room.Status.choices,
            "menu_items": MenuItem.objects.all(),
            "menu_categories": MenuItem.Category.choices,
            "promos": PromoCode.objects.all().order_by("-id"),
        },
    )
