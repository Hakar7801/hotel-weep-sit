"""Management command to populate realistic luxury hotel & cybersecurity demo data."""
from __future__ import annotations

from datetime import timedelta
from decimal import Decimal

from django.core.management.base import BaseCommand
from django.utils import timezone

from hotel_ops.models import (
    AdditionalServiceCatalog,
    Booking,
    MenuItem,
    PromoCode,
    RestaurantOrder,
    Room,
    SiteSettings,
)
from hotel_ops.services import (
    check_in_guest,
    create_additional_service_booking,
    create_restaurant_order,
    create_secure_booking,
    process_booking_payment,
)
from security_suite.models import AuditLog, SecurityAlert, User, WorkShift
from security_suite.patterns.factory import SecureEntityFactory


class Command(BaseCommand):
    help = "Seed Aegis Palace database with rooms, staff RBAC accounts, menus, services, bookings, and SOC telemetry."

    def handle(self, *args, **options):
        today = timezone.localdate()

        # 0. Initialize Site Settings & Default Admin ('admin' / 'admin')
        SiteSettings.get_solo()
        default_admin, created_admin = User.objects.get_or_create(
            username="admin",
            defaults={
                "first_name": "System",
                "last_name": "Administrator",
                "email": "admin@aegispalace.sa",
                "role": User.Role.ADMIN,
                "department": "Executive Administration",
                "is_staff": True,
                "is_superuser": True,
                "gdpr_consent": True,
                "gdpr_consent_at": timezone.now(),
            },
        )
        if created_admin:
            default_admin.set_password("admin")
            default_admin.save()

        # 1. Provision RBAC Users (Admin, Security Officer, Manager, Receptionist, Restaurant Staff, Guest)
        users_spec = [
            ("admin_aegis", "Faisal", "Al-Harbi", "admin@aegispalace.sa", User.Role.ADMIN, "Executive IT", "Aegis@Admin2026!", "1011223344", "+966501112233"),
            ("sec_officer", "Noura", "Al-Qahtani", "soc@aegispalace.sa", User.Role.SECURITY_OFFICER, "Cyber Defense SOC", "Aegis@Sec2026!", "1022334455", "+966502223344"),
            ("hotel_mgr", "Tariq", "Al-Mansour", "manager@aegispalace.sa", User.Role.MANAGER, "Operations", "Aegis@Mgr2026!", "1033445566", "+966503334455"),
            ("reception_1", "Sara", "Al-Otaibi", "frontdesk@aegispalace.sa", User.Role.RECEPTIONIST, "Front Desk", "Aegis@Rec2026!", "1044556677", "+966504445566"),
            ("chef_pos", "Omar", "Al-Zahrani", "pos@aegispalace.sa", User.Role.RESTAURANT_STAFF, "Culinary & POS", "Aegis@Pos2026!", "1055667788", "+966505556677"),
            ("guest_vip", "Khalid", "Al-Sulaiman", "khalid@guest.sa", User.Role.GUEST, "VIP Guest", "Guest@Pass2026!", "1099887766", "+966559988776"),
            ("guest_2", "Lama", "Al-Rashid", "lama@guest.sa", User.Role.GUEST, "Guest", "Guest@Pass2026!", "1088776655", "+966558877665"),
        ]

        created_users = {}
        for uname, fn, ln, email, role, dept, raw_pw, nid, phone in users_spec:
            u, created = User.objects.get_or_create(
                username=uname,
                defaults={
                    "first_name": fn,
                    "last_name": ln,
                    "email": email,
                    "role": role,
                    "department": dept,
                    "is_staff": role in {User.Role.ADMIN, User.Role.SECURITY_OFFICER},
                    "is_superuser": role == User.Role.ADMIN,
                    "gdpr_consent": True,
                    "gdpr_consent_at": timezone.now(),
                },
            )
            if created:
                u.set_password(raw_pw)
                u.set_national_id(nid)
                u.set_phone(phone)
                u.save()
            created_users[uname] = u

        # 2. Shifts
        for uname, stype, station in [
            ("reception_1", WorkShift.ShiftType.MORNING, "Main Lobby Front Desk"),
            ("sec_officer", WorkShift.ShiftType.MORNING, "SOC Monitoring Center"),
            ("chef_pos", WorkShift.ShiftType.EVENING, "Al-Diwan Fine Dining POS"),
        ]:
            WorkShift.objects.get_or_create(
                staff=created_users[uname],
                shift_date=today,
                shift_type=stype,
                defaults={"station": station, "notes": "Scheduled active security-cleared shift"},
            )

        # 3. Rooms
        rooms_spec = [
            ("101", Room.RoomType.STANDARD, 1, Decimal("750.00"), 2, Room.Status.AVAILABLE, "Wi-Fi 6E, Smart Lock NFC/QR, Nespresso, City View", "غرفة ملكية هادئة بتصميم عصري ونظام دخول ذكي مشفر."),
            ("102", Room.RoomType.STANDARD, 1, Decimal("790.00"), 2, Room.Status.AVAILABLE, "Wi-Fi 6E, Smart Lock NFC/QR, Rainfall Shower", "غرفة ديلوكس مجهزة بأحدث معايير الراحة والخصوصية."),
            ("201", Room.RoomType.DELUXE, 2, Decimal("1350.00"), 3, Room.Status.AVAILABLE, "Private Lounge, Smart Lock, Sea View, 65\" OLED", "جناح تنفيذي بإطلالة بحرية بانورامية وصالة خاصة."),
            ("301", Room.RoomType.SUITE, 3, Decimal("2200.00"), 4, Room.Status.AVAILABLE, "Jacuzzi Access, Butler Service, Smart Lock, Panoramic Terrace", "جناح بانورامي فاخر مع شرفة خاصة وخدمة الخادم الشخصي."),
            ("401", Room.RoomType.ROYAL, 4, Decimal("4800.00"), 6, Room.Status.AVAILABLE, "Private Pool, Biometric/QR Vault Lock, Chauffeur, Royal Dining", "الجناح الملكي الأعلى خصوصية وأماناً في برج إيجيس بالاس."),
            ("204", Room.RoomType.DELUXE, 2, Decimal("1350.00"), 3, Room.Status.MAINTENANCE, "Smart Lock Firmware Audit, HVAC Inspection", "تحت الصيانة الوقائية الدورية."),
        ]
        rooms = {}
        for num, rtype, flr, rate, cap, st, amen, desc in rooms_spec:
            r, _ = Room.objects.get_or_create(
                room_number=num,
                defaults={
                    "room_type": rtype,
                    "floor": flr,
                    "nightly_rate": rate,
                    "capacity": cap,
                    "status": st,
                    "amenities": amen,
                    "description": desc,
                },
            )
            rooms[num] = r

        # 4. Promo Codes
        PromoCode.objects.get_or_create(
            code="AEGIS20",
            defaults={"description": "خصم الافتتاح الملكي 20%", "discount_percent": 20, "valid_until": today + timedelta(days=90), "max_uses": 200},
        )
        PromoCode.objects.get_or_create(
            code="VIP15",
            defaults={"description": "خصم كبار الشخصيات 15%", "discount_percent": 15, "valid_until": today + timedelta(days=60), "max_uses": 100},
        )

        # 5. Menu Items (Subsystem 3)
        menu_spec = [
            ("Royal Arabic Breakfast Buffet", "بوفيه الإفطار الملكي المفتوح", MenuItem.Category.BUFFET, Decimal("185.00"), 80),
            ("Wagyu Tenderloin Truffle", "ستيك واجيو بالكمأ الأسود", MenuItem.Category.MAIN, Decimal("340.00"), 35),
            ("Saffron Sea Bass", "فيليه سيباس بالزعفران", MenuItem.Category.MAIN, Decimal("245.00"), 40),
            ("Artisan Arabic Coffee & Dates", "دلة قهوة عربية مختصة مع تمور فاخرة", MenuItem.Category.BEVERAGE, Decimal("75.00"), 100),
            ("Pistachio Kunafa Mille-Feuille", "كنافة ميل فاي بالفستق", MenuItem.Category.DESSERT, Decimal("95.00"), 45),
        ]
        menu_objs = []
        for name, name_ar, cat, price, stock in menu_spec:
            m, _ = MenuItem.objects.get_or_create(
                name=name,
                defaults={"name_ar": name_ar, "category": cat, "price": price, "stock_qty": stock},
            )
            menu_objs.append(m)

        # 6. Additional Services Catalog (Subsystem 4)
        svc_spec = [
            ("Express VIP Dry Cleaning", "خدمة الغسيل والكي السريع (VIP)", AdditionalServiceCatalog.Category.LAUNDRY, Decimal("140.00"), "2 Hours"),
            ("Private Skyline Jacuzzi Session", "حجز جلسة الجاكوزي البانورامي الخاصة", AdditionalServiceCatalog.Category.JACUZZI, Decimal("450.00"), "90 Minutes"),
            ("Mercedes S-Class Airport Chauffeur", "توصيل ليموزين فاخرة (المطار / جولات)", AdditionalServiceCatalog.Category.TRANSPORT, Decimal("550.00"), "One Way / Tour"),
            ("Private Cinema & VR Lounge", "قاعة السينما الخاصة والترفيه", AdditionalServiceCatalog.Category.ENTERTAINMENT, Decimal("390.00"), "3 Hours"),
        ]
        svc_objs = []
        for name, name_ar, cat, price, dur in svc_spec:
            s, _ = AdditionalServiceCatalog.objects.get_or_create(
                name=name,
                defaults={"name_ar": name_ar, "category": cat, "unit_price": price, "duration_label": dur},
            )
            svc_objs.append(s)

        # 7. Sample Bookings & Live Demo State (only if none exist yet)
        if not Booking.objects.exists():
            guest_vip = created_users["guest_vip"]
            guest_2 = created_users["guest_2"]
            rec = created_users["reception_1"]
            chef = created_users["chef_pos"]

            # Booking 1: Checked-in with Smart Lock + Restaurant Order + Jacuzzi (Partial unpaid -> tests Forced Business Logic!)
            b1 = create_secure_booking(
                guest=guest_vip,
                room=rooms["301"],
                check_in_date=today,
                check_out_date=today + timedelta(days=2),
                channel=Booking.Channel.ONLINE,
                promo_code_str="VIP15",
                special_requests="High floor, quiet suite",
                ip_address="192.168.10.25",
            )
            process_booking_payment(
                booking=b1,
                actor=guest_vip,
                provider="stripe",
                card_number="4242424242424242",
                exp_month=12,
                exp_year=2028,
                cvv="123",
                ip_address="192.168.10.25",
            )
            check_in_guest(booking=b1, staff_actor=rec, ip_address="10.0.2.15")
            create_restaurant_order(
                booking=b1,
                menu_item=menu_objs[1],
                quantity=1,
                ordered_by=chef,
                service_mode=RestaurantOrder.Mode.ROOM_SERVICE,
                ip_address="10.0.3.20",
            )
            create_additional_service_booking(
                booking=b1,
                service=svc_objs[1],
                quantity=1,
                scheduled_for="Tonight 20:30",
                requested_by=guest_vip,
                ip_address="192.168.10.25",
            )

            # Booking 2: Confirmed & fully paid, ready for check-in at Front Desk
            b2 = create_secure_booking(
                guest=guest_2,
                room=rooms["201"],
                check_in_date=today,
                check_out_date=today + timedelta(days=3),
                channel=Booking.Channel.PHONE,
                promo_code_str="AEGIS20",
                ip_address="10.0.2.15",
            )
            process_booking_payment(
                booking=b2,
                actor=guest_2,
                provider="paypal",
                card_number="5555555555554444",
                exp_month=8,
                exp_year=2029,
                cvv="456",
                ip_address="172.16.4.8",
            )

        # 8. Seed initial SOC alert example if none exist
        if not SecurityAlert.objects.exists():
            SecureEntityFactory.create_security_alert(
                title="Blocked External Probe on /api/v1/security/alerts/",
                category="Broken Access Control",
                severity="MEDIUM",
                source_ip="45.155.205.91",
                description="Automated scanner blocked by RBAC + Rate Limiter at edge gateway.",
            )
            AuditLog.record(
                actor=created_users["sec_officer"],
                action="BASELINE_SECURITY_CHECK",
                resource="System:AegisPalace",
                status="SUCCESS",
                ip_address="10.0.1.10",
                details={"tls": "1.3", "encryption": "AES-256-GCM", "hasher": "Argon2id"},
            )

        self.stdout.write(self.style.SUCCESS("Aegis Palace seeded successfully!"))
