from django.contrib import admin
from .models import AuditLog, SecurityAlert, User, WorkShift


@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ("username", "email", "role", "mfa_enabled", "failed_login_attempts", "is_active")
    list_filter = ("role", "mfa_enabled", "is_active")
    search_fields = ("username", "email")


@admin.register(WorkShift)
class WorkShiftAdmin(admin.ModelAdmin):
    list_display = ("staff", "shift_date", "shift_type", "station", "is_active")
    list_filter = ("shift_type", "is_active")


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "actor_username", "actor_role", "action", "resource", "status", "ip_address")
    list_filter = ("status", "actor_role", "action")
    readonly_fields = ("timestamp", "actor", "actor_username", "actor_role", "action", "resource", "status", "ip_address", "details_json", "prev_hash", "record_hash")


@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ("created_at", "severity", "category", "title", "source_ip", "is_resolved")
    list_filter = ("severity", "is_resolved", "category")
