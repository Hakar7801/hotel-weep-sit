"""Tests for Admin Full CMS Control, User Management, Self-Profile Isolation, and Clean Login."""
from decimal import Decimal

from django.test import Client
from django.urls import reverse
import pytest

from hotel_ops.models import AdditionalServiceCatalog, Room, SiteSettings
from security_suite.models import User


@pytest.mark.django_db
def test_login_page_has_no_demo_credentials_and_admin_can_login():
    admin = User.objects.create_superuser(username="admin", email="admin@aegis.sa", password="admin", role=User.Role.ADMIN)
    client = Client()

    resp_get = client.get(reverse("login"))
    assert resp_get.status_code == 200
    assert b"fillDemoLogin" not in resp_get.content
    assert b"Aegis@Admin2026" not in resp_get.content
    assert b"admin_aegis" not in resp_get.content

    resp_post = client.post(reverse("login"), {"username": "admin", "password": "admin"})
    assert resp_post.status_code == 302
    assert int(client.session["_auth_user_id"]) == admin.pk


@pytest.mark.django_db
def test_admin_can_edit_site_name_and_add_edit_delete_services():
    admin = User.objects.create_superuser(username="admin", email="admin@aegis.sa", password="admin", role=User.Role.ADMIN)
    client = Client()
    client.force_login(admin)

    # 1. Edit site name
    resp = client.post(
        reverse("site_control"),
        {
            "action": "save_site",
            "hotel_name_ar": "قصر النخبة الملكي",
            "hotel_name_en": "Elite Royal Palace",
            "tagline": "ضيافة فاخرة آمنة",
            "hero_title": "مرحباً بكم في قصر النخبة",
            "hero_subtitle": "تجربة فندقية محمية بالكامل",
            "contact_email": "info@eliteroyal.sa",
            "contact_phone": "+966500009999",
            "footer_text": "Elite Royal © 2026",
            "vat_percent": "15.00",
        },
    )
    assert resp.status_code == 302
    assert SiteSettings.get_solo().hotel_name_ar == "قصر النخبة الملكي"
    home_resp = client.get(reverse("home"))
    assert "قصر النخبة الملكي".encode("utf-8") in home_resp.content

    # 2. Add, edit, and delete service
    client.post(
        reverse("site_control"),
        {
            "action": "add_service",
            "name_ar": "سبا ملكي خاص",
            "name": "Royal Private Spa",
            "category": AdditionalServiceCatalog.Category.JACUZZI,
            "unit_price": "500.00",
            "duration_label": "60 Min",
            "is_active": "on",
        },
    )
    svc = AdditionalServiceCatalog.objects.get(name="Royal Private Spa")
    client.post(
        reverse("site_control"),
        {
            "action": "edit_service",
            "service_id": svc.pk,
            "name_ar": "سبا ملكي محدّث",
            "name": "Royal Private Spa",
            "category": AdditionalServiceCatalog.Category.JACUZZI,
            "unit_price": "650.00",
            "duration_label": "90 Min",
            "is_active": "on",
        },
    )
    svc.refresh_from_db()
    assert svc.unit_price == Decimal("650.00")

    client.post(reverse("site_control"), {"action": "delete_service", "service_id": svc.pk})
    assert not AdditionalServiceCatalog.objects.filter(pk=svc.pk).exists()


@pytest.mark.django_db
def test_admin_can_edit_any_user_and_user_edits_only_self():
    admin = User.objects.create_superuser(username="admin", email="admin@aegis.sa", password="admin", role=User.Role.ADMIN)
    guest1 = User.objects.create_user(username="guest1", email="g1@aegis.sa", password="Strong@Password123", role=User.Role.GUEST)
    guest2 = User.objects.create_user(username="guest2", email="g2@aegis.sa", password="Strong@Password123", role=User.Role.GUEST)

    # Admin edits guest1
    admin_client = Client()
    admin_client.force_login(admin)
    resp_edit = admin_client.post(
        reverse("admin_user_edit", args=[guest1.pk]),
        {
            "username": "guest1_updated",
            "first_name": "Ali",
            "last_name": "Hassan",
            "email": "ali@aegis.sa",
            "role": User.Role.GUEST,
            "department": "VIP",
            "phone": "+966551234567",
            "national_id": "1022334455",
            "is_active": "on",
        },
    )
    assert resp_edit.status_code == 302
    guest1.refresh_from_db()
    assert guest1.username == "guest1_updated"
    assert guest1.get_decrypted_phone() == "+966551234567"

    # Regular guest edits ONLY self via /account/profile/
    g_client = Client()
    g_client.force_login(guest2)
    resp_self = g_client.post(
        reverse("profile"),
        {
            "username": "guest2",
            "first_name": "Sami",
            "last_name": "Nasser",
            "email": "sami@aegis.sa",
            "phone": "+966557778888",
            "national_id": "1099112233",
        },
    )
    assert resp_self.status_code == 302
    guest2.refresh_from_db()
    assert guest2.first_name == "Sami"

    # Regular guest CANNOT access admin user edit or site control (403 Forbidden)
    assert g_client.get(reverse("admin_user_edit", args=[guest1.pk])).status_code == 403
    assert g_client.get(reverse("admin_users_manage")).status_code == 403
    assert g_client.get(reverse("site_control")).status_code == 403
