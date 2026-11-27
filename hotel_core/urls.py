"""URL routing for Aegis Palace — Secure Hotel Management System."""
from django.contrib import admin
from django.urls import path

from hotel_ops import api_views as hotel_api
from hotel_ops import views as hotel_views
from security_suite import api_views as sec_api
from security_suite import views as sec_views

urlpatterns = [
    path("admin/", admin.site.urls),
    # Core Luxury Portal
    path("", hotel_views.home_view, name="home"),
    # Auth, Profile & MFA
    path("auth/login/", sec_views.login_view, name="login"),
    path("auth/register/", sec_views.register_view, name="register"),
    path("auth/logout/", sec_views.logout_view, name="logout"),
    path("auth/mfa/", sec_views.mfa_setup_view, name="mfa_setup"),
    path("account/profile/", sec_views.profile_view, name="profile"),
    # Subsystem 1: Booking & Payments
    path("rooms/", hotel_views.rooms_booking_view, name="rooms"),
    path("bookings/", hotel_views.my_bookings_view, name="my_bookings"),
    path("bookings/<int:booking_id>/invoice/", hotel_views.invoice_detail_view, name="invoice_detail"),
    # Subsystem 2: Check-in / Check-out & Smart Lock
    path("frontdesk/", hotel_views.frontdesk_view, name="frontdesk"),
    # Subsystem 3 & 4: Restaurant POS & Additional Services
    path("restaurant/", hotel_views.restaurant_view, name="restaurant"),
    path("services/", hotel_views.additional_services_view, name="additional_services"),
    # Subsystem 5 & 6: Staff/Shifts, Executive Reporting, Site CMS, Users & SOC Security Center
    path("admin-dashboard/", hotel_views.admin_dashboard_view, name="admin_dashboard"),
    path("admin-dashboard/export-csv/", hotel_views.export_financial_csv_view, name="export_financial_csv"),
    path("site-control/", hotel_views.site_control_view, name="site_control"),
    path("admin-users/", sec_views.admin_users_manage_view, name="admin_users_manage"),
    path("admin-users/<int:user_id>/edit/", sec_views.admin_user_edit_view, name="admin_user_edit"),
    path("soc/", sec_views.security_soc_view, name="security_soc"),
    path("staff-shifts/", sec_views.staff_shifts_view, name="staff_shifts"),
    # Versioned Secure REST API (v1 - OAuth2/JWT + Rate Limit + Input Validation)
    path("api/v1/auth/token/", sec_api.SecureJWTTokenAPIView.as_view(), name="api_token"),
    path("api/v1/users/<int:user_id>/profile/", sec_api.GuestProfileProxyAPIView.as_view(), name="api_profile_proxy"),
    path("api/v1/security/alerts/", sec_api.SecurityAlertsAPIView.as_view(), name="api_security_alerts"),
    path("api/v1/security/ssrf-check/", sec_api.WebhookVerifySSRFAPIView.as_view(), name="api_ssrf_check"),
    path("api/v1/rooms/", hotel_api.RoomListAPIView.as_view(), name="api_rooms"),
    path("api/v1/bookings/", hotel_api.BookingListCreateAPIView.as_view(), name="api_bookings"),
    path("api/v1/bookings/<int:booking_id>/", hotel_api.BookingDetailAPIView.as_view(), name="api_booking_detail"),
    path("api/v1/bookings/<int:booking_id>/pay/", hotel_api.BookingPaymentAPIView.as_view(), name="api_booking_pay"),
    path("api/v1/bookings/<int:booking_id>/<str:action>/", hotel_api.CheckInOutAPIView.as_view(), name="api_booking_checkinout"),
    path("api/v1/smartlock/unlock/", hotel_api.SmartLockUnlockAPIView.as_view(), name="api_smartlock_unlock"),
]
