"""Security Views: Login (Lockout + CAPTCHA + MFA), Register (AES-256 PII), SOC Dashboard, Staff & Shifts."""
from __future__ import annotations

import base64
from io import BytesIO
import random

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
import pyotp
import qrcode

from .forms import (
    AdminUserEditForm,
    SecureLoginForm,
    SecureRegisterForm,
    SelfProfileEditForm,
    StaffCreateForm,
    WorkShiftForm,
)
from .models import AuditLog, SecurityAlert, User, WorkShift
from .patterns.factory import SecureEntityFactory
from .patterns.proxy import SensitiveResourceProxy
from .patterns.singleton import DatabaseConnectionManager, SecurityConfigVault
from .permissions import get_client_ip, require_roles, validate_external_url_ssrf


def security_context_processor(request: HttpRequest) -> dict:
    """Inject unresolved critical/high alert count into navbar for authorized staff."""
    open_alerts = 0
    if request.user.is_authenticated and getattr(request.user, "role", "GUEST") in {
        "ADMIN",
        "SECURITY_OFFICER",
        "MANAGER",
    }:
        open_alerts = SecurityAlert.objects.filter(is_resolved=False).count()
    return {"open_security_alerts_count": open_alerts}


def _generate_math_captcha(request: HttpRequest) -> str:
    a = random.randint(2, 9)
    b = random.randint(1, 9)
    request.session["login_captcha_expected"] = str(a + b)
    request.session["login_captcha_question"] = f"{a} + {b} = ?"
    return request.session["login_captcha_question"]


def login_view(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        return redirect("home")

    ip = get_client_ip(request)
    fail_key = "session_login_failures"
    session_fails = int(request.session.get(fail_key, 0))
    captcha_required = session_fails >= getattr(settings, "CAPTCHA_THRESHOLD_ATTEMPTS", 2)

    if request.method == "POST":
        form = SecureLoginForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data["username"].strip()
            password = form.cleaned_data["password"]
            mfa_code = form.cleaned_data.get("mfa_code", "").strip()
            captcha_answer = form.cleaned_data.get("captcha_answer", "").strip()

            if captcha_required:
                expected = request.session.get("login_captcha_expected")
                if not expected or captcha_answer != expected:
                    AuditLog.record(
                        actor=None,
                        action="LOGIN_CAPTCHA_FAILED",
                        resource=f"User:{username}",
                        status="BLOCKED",
                        ip_address=ip,
                    )
                    messages.error(request, "فشل التحقق الأمني (CAPTCHA) — يرجى المحاولة مرة أخرى.")
                    _generate_math_captcha(request)
                    return render(
                        request,
                        "auth/login.html",
                        {
                            "form": form,
                            "captcha_required": True,
                            "captcha_question": request.session.get("login_captcha_question"),
                        },
                    )

            candidate = User.objects.filter(username=username).first()
            if candidate and candidate.is_locked():
                AuditLog.record(
                    actor=candidate,
                    action="LOGIN_LOCKED_OUT",
                    resource=f"User:{username}",
                    status="BLOCKED",
                    ip_address=ip,
                    details={"locked_until": str(candidate.locked_until)},
                )
                messages.error(request, "الحساب مقفل مؤقتاً بسبب محاولات دخول فاشلة متكررة (Account Lockout).")
                return render(
                    request,
                    "auth/login.html",
                    {
                        "form": form,
                        "captcha_required": True,
                        "captcha_question": _generate_math_captcha(request),
                    },
                )

            user = authenticate(request, username=username, password=password)
            if user is None:
                request.session[fail_key] = session_fails + 1
                if candidate:
                    just_locked = candidate.register_failed_login(
                        max_attempts=getattr(settings, "MAX_FAILED_LOGIN_ATTEMPTS", 5),
                        lockout_minutes=getattr(settings, "ACCOUNT_LOCKOUT_MINUTES", 15),
                    )
                    if just_locked:
                        SecureEntityFactory.create_security_alert(
                            title=f"Brute Force Account Lockout: {username}",
                            category="Brute Force / Authentication",
                            severity="HIGH",
                            source_ip=ip,
                            actor=candidate,
                            description=f"Account '{username}' locked after {candidate.failed_login_attempts} failed attempts.",
                        )
                AuditLog.record(
                    actor=candidate,
                    action="LOGIN_FAILED",
                    resource=f"User:{username}",
                    status="FAILED",
                    ip_address=ip,
                    details={"session_failures": request.session[fail_key]},
                )
                messages.error(request, "اسم المستخدم أو كلمة المرور غير صحيحة.")
                captcha_required = request.session[fail_key] >= getattr(settings, "CAPTCHA_THRESHOLD_ATTEMPTS", 2)
                return render(
                    request,
                    "auth/login.html",
                    {
                        "form": form,
                        "captcha_required": captcha_required,
                        "captcha_question": _generate_math_captcha(request) if captcha_required else "",
                    },
                )

            # Password verified; check MFA if enabled
            if user.mfa_enabled:
                if not mfa_code:
                    messages.warning(request, "هذا الحساب محمي بالمصادقة الثنائية (MFA). أدخل رمز TOTP.")
                    return render(
                        request,
                        "auth/login.html",
                        {
                            "form": form,
                            "mfa_prompt": True,
                            "captcha_required": captcha_required,
                            "captcha_question": request.session.get("login_captcha_question", ""),
                        },
                    )
                if not user.verify_totp(mfa_code):
                    AuditLog.record(
                        actor=user,
                        action="MFA_VERIFICATION_FAILED",
                        resource=f"User:{user.username}",
                        status="FAILED",
                        ip_address=ip,
                    )
                    messages.error(request, "رمز المصادقة الثنائية (MFA/TOTP) غير صحيح.")
                    return render(
                        request,
                        "auth/login.html",
                        {
                            "form": form,
                            "mfa_prompt": True,
                            "captcha_required": captcha_required,
                            "captcha_question": request.session.get("login_captcha_question", ""),
                        },
                    )

            user.reset_failed_logins()
            request.session[fail_key] = 0
            login(request, user)
            request.session.cycle_key()  # Prevent Session Fixation
            AuditLog.record(
                actor=user,
                action="LOGIN_SUCCESS",
                resource=f"User:{user.username}",
                status="SUCCESS",
                ip_address=ip,
                details={"mfa_used": user.mfa_enabled},
            )
            messages.success(request, f"مرحباً {user.get_full_name() or user.username} — تم تسجيل الدخول بشكل آمن.")
            return redirect("home")
    else:
        form = SecureLoginForm()
        if captcha_required:
            _generate_math_captcha(request)

    return render(
        request,
        "auth/login.html",
        {
            "form": form,
            "captcha_required": captcha_required,
            "captcha_question": request.session.get("login_captcha_question", ""),
        },
    )


def register_view(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        return redirect("home")

    ip = get_client_ip(request)
    if request.method == "POST":
        form = SecureRegisterForm(request.POST)
        if form.is_valid():
            user = User(
                username=form.cleaned_data["username"],
                first_name=form.cleaned_data["first_name"],
                last_name=form.cleaned_data["last_name"],
                email=form.cleaned_data["email"],
                role=User.Role.GUEST,
                gdpr_consent=True,
                gdpr_consent_at=timezone.now(),
            )
            user.set_password(form.cleaned_data["password"])
            user.set_phone(form.cleaned_data["phone"])
            user.set_national_id(form.cleaned_data["national_id"])
            user.save()

            AuditLog.record(
                actor=user,
                action="GUEST_REGISTERED",
                resource=f"User:{user.pk}",
                status="SUCCESS",
                ip_address=ip,
                details={"pii_encrypted": "AES-256-GCM", "hasher": "Argon2id"},
            )
            login(request, user)
            messages.success(request, "تم إنشاء الحساب وتشفير بياناتك الحساسة بمعيار AES-256-GCM بنجاح.")
            return redirect("home")
    else:
        form = SecureRegisterForm()

    return render(request, "auth/register.html", {"form": form})


@login_required
def logout_view(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        ip = get_client_ip(request)
        AuditLog.record(
            actor=request.user,
            action="LOGOUT",
            resource=f"User:{request.user.username}",
            status="SUCCESS",
            ip_address=ip,
        )
        logout(request)
        messages.info(request, "تم تسجيل الخروج وإنهاء الجلسة بأمان.")
    return redirect("login")


@login_required
def mfa_setup_view(request: HttpRequest) -> HttpResponse:
    ip = get_client_ip(request)
    secret = request.user.ensure_mfa_secret()
    uri = pyotp.TOTP(secret).provisioning_uri(name=request.user.email or request.user.username, issuer_name="Aegis Palace Hotel")

    qr = qrcode.make(uri)
    buf = BytesIO()
    qr.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    if request.method == "POST":
        action = request.POST.get("action", "enable")
        if action == "disable":
            request.user.mfa_enabled = False
            request.user.save(update_fields=["mfa_enabled"])
            AuditLog.record(
                actor=request.user,
                action="MFA_DISABLED",
                resource=f"User:{request.user.username}",
                status="SUCCESS",
                ip_address=ip,
            )
            messages.warning(request, "تم تعطيل المصادقة الثنائية (MFA).")
            return redirect("mfa_setup")

        code = request.POST.get("otp_code", "").strip()
        if request.user.verify_totp(code):
            request.user.mfa_enabled = True
            request.user.save(update_fields=["mfa_enabled"])
            AuditLog.record(
                actor=request.user,
                action="MFA_ENABLED",
                resource=f"User:{request.user.username}",
                status="SUCCESS",
                ip_address=ip,
            )
            messages.success(request, "تم تفعيل المصادقة الثنائية (TOTP MFA) بنجاح!")
            return redirect("mfa_setup")
        messages.error(request, "الرمز المدخل غير مطابق للرمز الحالي.")

    proxy = SensitiveResourceProxy(request.user, ip)
    profile_data = proxy.get_guest_profile(request.user)

    return render(
        request,
        "auth/mfa_setup.html",
        {
            "qr_b64": qr_b64,
            "current_demo_otp": pyotp.TOTP(secret).now(),
            "profile_data": profile_data,
        },
    )


@login_required
@require_roles({"ADMIN", "SECURITY_OFFICER", "MANAGER"})
def security_soc_view(request: HttpRequest) -> HttpResponse:
    """Subsystem 6 & Phase 6: Real-time Security Operations Center (SOC) Dashboard."""
    ip = get_client_ip(request)

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "resolve_alert":
            try:
                alert_id = int(str(request.POST.get("alert_id", "")).strip())
            except ValueError:
                messages.error(request, "معرف التنبيه غير صالح.")
                return redirect("security_soc")
            alert = get_object_or_404(SecurityAlert, pk=alert_id)
            alert.is_resolved = True
            alert.resolved_at = timezone.now()
            alert.resolved_by = request.user
            alert.save(update_fields=["is_resolved", "resolved_at", "resolved_by"])
            AuditLog.record(
                actor=request.user,
                action="SOC_ALERT_RESOLVED",
                resource=f"SecurityAlert:{alert.pk}",
                status="SUCCESS",
                ip_address=ip,
            )
            messages.success(request, f"تمت معالجة وإغلاق التنبيه #{alert.pk}.")
            return redirect("security_soc")

        if action == "ssrf_test":
            test_url = request.POST.get("callback_url", "")
            try:
                validate_external_url_ssrf(test_url)
                AuditLog.record(
                    actor=request.user,
                    action="SSRF_WHITELIST_PASSED",
                    resource=test_url,
                    status="SUCCESS",
                    ip_address=ip,
                )
                messages.success(request, f"الرابط الخارجي موثوق ضمن القائمة البيضاء (Whitelist): {test_url}")
            except ValueError as exc:
                AuditLog.record(
                    actor=request.user,
                    action="SSRF_ATTACK_BLOCKED",
                    resource=test_url[:140],
                    status="BLOCKED",
                    ip_address=ip,
                    details={"reason": str(exc)},
                )
                SecureEntityFactory.create_security_alert(
                    title="SSRF Attempt Blocked by Whitelist Guard",
                    category="SSRF",
                    severity="CRITICAL",
                    source_ip=ip,
                    actor=request.user,
                    description=f"Blocked external request probe to '{test_url}': {exc}",
                )
                messages.error(request, f"تم إحباط محاولة SSRF: {exc}")
            return redirect("security_soc")

    alerts = SecurityAlert.objects.all()[:30]
    logs = AuditLog.objects.all()[:40]
    integrity_valid = all(log.verify_integrity() for log in logs[:15])

    severity_breakdown = dict(
        SecurityAlert.objects.filter(is_resolved=False).values_list("severity").annotate(c=Count("id"))
    )
    db_health = DatabaseConnectionManager().check_health()
    vault_policy = SecurityConfigVault().policy

    return render(
        request,
        "admin_soc/security_soc.html",
        {
            "alerts": alerts,
            "logs": logs,
            "integrity_valid": integrity_valid,
            "severity_breakdown": severity_breakdown,
            "total_logs": AuditLog.objects.count(),
            "blocked_events": AuditLog.objects.filter(status="BLOCKED").count(),
            "open_alerts": SecurityAlert.objects.filter(is_resolved=False).count(),
            "db_health": db_health,
            "vault_policy": vault_policy,
        },
    )


@login_required
@require_roles({"ADMIN", "MANAGER", "SECURITY_OFFICER"})
def staff_shifts_view(request: HttpRequest) -> HttpResponse:
    """Subsystem 5: Staff RBAC Management & Work Shifts."""
    ip = get_client_ip(request)
    staff_form = StaffCreateForm()
    shift_form = WorkShiftForm()
    shift_form.fields["staff"].queryset = User.objects.exclude(role=User.Role.GUEST)

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "create_staff":
            if request.user.role not in {"ADMIN", "MANAGER"}:
                raise PermissionDenied("Only Admin or Manager can provision staff accounts.")
            staff_form = StaffCreateForm(request.POST)
            if staff_form.is_valid():
                new_user = User(
                    username=staff_form.cleaned_data["username"],
                    first_name=staff_form.cleaned_data["first_name"],
                    last_name=staff_form.cleaned_data["last_name"],
                    email=staff_form.cleaned_data["email"],
                    role=staff_form.cleaned_data["role"],
                    department=staff_form.cleaned_data["department"],
                )
                new_user.set_password(staff_form.cleaned_data["password"])
                new_user.save()
                AuditLog.record(
                    actor=request.user,
                    action="STAFF_CREATED",
                    resource=f"User:{new_user.username}",
                    status="SUCCESS",
                    ip_address=ip,
                    details={"assigned_role": new_user.role},
                )
                messages.success(request, f"تم إنشاء حساب الموظف {new_user.username} بصلاحية {new_user.role}.")
                return redirect("staff_shifts")

        elif action == "change_role":
            if request.user.role != "ADMIN" and not request.user.is_superuser:
                AuditLog.record(
                    actor=request.user,
                    action="UNAUTHORIZED_ROLE_CHANGE",
                    resource="UserRole",
                    status="BLOCKED",
                    ip_address=ip,
                )
                raise PermissionDenied("Only System Admin can change user roles.")
            try:
                target_id = int(str(request.POST.get("user_id", "")).strip())
            except ValueError:
                messages.error(request, "معرف المستخدم غير صالح.")
                return redirect("staff_shifts")
            new_role = request.POST.get("new_role")
            target = get_object_or_404(User, pk=target_id)
            if new_role in dict(User.Role.choices):
                old_role = target.role
                target.role = new_role
                target.save(update_fields=["role"])
                AuditLog.record(
                    actor=request.user,
                    action="ROLE_CHANGED",
                    resource=f"User:{target.username}",
                    status="SUCCESS",
                    ip_address=ip,
                    details={"old_role": old_role, "new_role": new_role},
                )
                SecureEntityFactory.create_security_alert(
                    title=f"Privilege Change: {target.username} ({old_role} -> {new_role})",
                    category="Privilege Change",
                    severity="MEDIUM",
                    source_ip=ip,
                    actor=request.user,
                    description=f"Role modified by {request.user.username}.",
                )
                messages.success(request, f"تم تحديث صلاحية {target.username} إلى {new_role} وتسجيل ذلك أمنياً.")
                return redirect("staff_shifts")

        elif action == "assign_shift":
            shift_form = WorkShiftForm(request.POST)
            shift_form.fields["staff"].queryset = User.objects.exclude(role=User.Role.GUEST)
            if shift_form.is_valid():
                shift = shift_form.save()
                AuditLog.record(
                    actor=request.user,
                    action="SHIFT_ASSIGNED",
                    resource=f"WorkShift:{shift.pk}",
                    status="SUCCESS",
                    ip_address=ip,
                )
                messages.success(request, "تمت جدولة الوردية بنجاح.")
                return redirect("staff_shifts")

    staff_users = User.objects.exclude(role=User.Role.GUEST).order_by("role", "username")
    shifts = WorkShift.objects.select_related("staff").all()[:25]

    return render(
        request,
        "admin_soc/staff_shifts.html",
        {
            "staff_users": staff_users,
            "shifts": shifts,
            "staff_form": staff_form,
            "shift_form": shift_form,
            "roles": User.Role.choices,
        },
    )


@login_required
def profile_view(request: HttpRequest) -> HttpResponse:
    """Self-service account page: users can edit ONLY their own data and password."""
    ip = get_client_ip(request)
    user = request.user

    if request.method == "POST":
        form = SelfProfileEditForm(request.POST, current_user=user)
        if form.is_valid():
            user.username = form.cleaned_data["username"]
            user.first_name = form.cleaned_data["first_name"]
            user.last_name = form.cleaned_data["last_name"]
            user.email = form.cleaned_data["email"]
            if form.cleaned_data.get("phone") is not None:
                user.set_phone(form.cleaned_data["phone"])
            if form.cleaned_data.get("national_id") is not None:
                user.set_national_id(form.cleaned_data["national_id"])

            new_pw = form.cleaned_data.get("new_password")
            if new_pw:
                user.set_password(new_pw)
            user.save()
            if new_pw:
                update_session_auth_hash(request, user)

            AuditLog.record(
                actor=user,
                action="SELF_PROFILE_UPDATED",
                resource=f"User:{user.pk}",
                status="SUCCESS",
                ip_address=ip,
                details={"password_changed": bool(new_pw)},
            )
            messages.success(request, "تم تحديث بيانات حسابك الشخصي وتشفيرها بنجاح.")
            return redirect("profile")
        messages.error(request, "يرجى تصحيح الأخطاء أدناه.")
    else:
        form = SelfProfileEditForm(
            current_user=user,
            initial={
                "username": user.username,
                "first_name": user.first_name,
                "last_name": user.last_name,
                "email": user.email,
                "phone": user.get_decrypted_phone(),
                "national_id": user.get_decrypted_national_id(),
            },
        )

    return render(request, "auth/profile.html", {"form": form})


@login_required
@require_roles({"ADMIN"})
def admin_users_manage_view(request: HttpRequest) -> HttpResponse:
    """System Admin: View, search, unlock, or delete any user account (Guests & Staff)."""
    ip = get_client_ip(request)
    if request.method == "POST":
        action = request.POST.get("action")
        target = get_object_or_404(User, pk=request.POST.get("user_id"))

        if action == "unlock_user":
            target.reset_failed_logins()
            AuditLog.record(
                actor=request.user,
                action="ADMIN_UNLOCKED_USER",
                resource=f"User:{target.username}",
                status="SUCCESS",
                ip_address=ip,
            )
            messages.success(request, f"تم فك قفل الحساب {target.username}.")
            return redirect("admin_users_manage")

        if action == "delete_user":
            if target.pk == request.user.pk:
                messages.error(request, "لا يمكنك حذف حسابك النشط حالياً.")
                return redirect("admin_users_manage")
            uname = target.username
            target.delete()
            AuditLog.record(
                actor=request.user,
                action="ADMIN_DELETED_USER",
                resource=f"User:{uname}",
                status="SUCCESS",
                ip_address=ip,
            )
            messages.success(request, f"تم حذف المستخدم {uname}.")
            return redirect("admin_users_manage")

    query = (request.GET.get("q") or "").strip()
    users_qs = User.objects.all().order_by("role", "username")
    if query:
        users_qs = users_qs.filter(username__icontains=query) | users_qs.filter(email__icontains=query)

    return render(request, "admin_soc/users_manage.html", {"users_list": users_qs, "query": query})


@login_required
@require_roles({"ADMIN"})
def admin_user_edit_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """System Admin: Edit ANY user's details, role, PII, active flag, or password."""
    ip = get_client_ip(request)
    target = get_object_or_404(User, pk=user_id)

    if request.method == "POST":
        form = AdminUserEditForm(request.POST, target_user=target)
        if form.is_valid():
            old_role = target.role
            target.username = form.cleaned_data["username"]
            target.first_name = form.cleaned_data.get("first_name", "")
            target.last_name = form.cleaned_data.get("last_name", "")
            target.email = form.cleaned_data.get("email", "")
            target.role = form.cleaned_data["role"]
            target.department = form.cleaned_data.get("department", "General")
            target.is_active = bool(form.cleaned_data.get("is_active"))
            target.is_staff = target.role in {User.Role.ADMIN, User.Role.SECURITY_OFFICER}
            if target.role == User.Role.ADMIN:
                target.is_superuser = True

            if form.cleaned_data.get("phone") is not None:
                target.set_phone(form.cleaned_data["phone"])
            if form.cleaned_data.get("national_id") is not None:
                target.set_national_id(form.cleaned_data["national_id"])

            new_pw = form.cleaned_data.get("new_password")
            if new_pw:
                target.set_password(new_pw)
            target.save()

            if target.pk == request.user.pk and new_pw:
                update_session_auth_hash(request, target)

            AuditLog.record(
                actor=request.user,
                action="ADMIN_EDITED_USER",
                resource=f"User:{target.username}",
                status="SUCCESS",
                ip_address=ip,
                details={"old_role": old_role, "new_role": target.role, "password_reset": bool(new_pw)},
            )
            messages.success(request, f"تم تحديث بيانات المستخدم {target.username} بنجاح.")
            return redirect("admin_users_manage")
        messages.error(request, "تعذر الحفظ — تحقق من الحقول.")
    else:
        form = AdminUserEditForm(
            target_user=target,
            initial={
                "username": target.username,
                "first_name": target.first_name,
                "last_name": target.last_name,
                "email": target.email,
                "role": target.role,
                "department": target.department,
                "phone": target.get_decrypted_phone(),
                "national_id": target.get_decrypted_national_id(),
                "is_active": target.is_active,
            },
        )

    return render(request, "admin_soc/user_edit.html", {"form": form, "target_user": target, "roles": User.Role.choices})

