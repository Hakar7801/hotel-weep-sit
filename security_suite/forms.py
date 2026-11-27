"""Security & Authentication forms with strong validation and CAPTCHA challenge."""
from __future__ import annotations

from django import forms
from django.contrib.auth.password_validation import validate_password

from .models import User, WorkShift


class SecureLoginForm(forms.Form):
    username = forms.CharField(max_length=150)
    password = forms.CharField(widget=forms.PasswordInput)
    mfa_code = forms.CharField(max_length=12, required=False)
    captcha_answer = forms.CharField(max_length=16, required=False)


class SecureRegisterForm(forms.Form):
    username = forms.CharField(min_length=3, max_length=150)
    first_name = forms.CharField(max_length=80)
    last_name = forms.CharField(max_length=80)
    email = forms.EmailField()
    phone = forms.CharField(max_length=24)
    national_id = forms.CharField(min_length=6, max_length=32)
    password = forms.CharField(widget=forms.PasswordInput)
    confirm_password = forms.CharField(widget=forms.PasswordInput)
    gdpr_consent = forms.BooleanField(required=True)

    def clean_username(self) -> str:
        uname = self.cleaned_data["username"].strip()
        if User.objects.filter(username__iexact=uname).exists():
            raise forms.ValidationError("Username is already taken.")
        return uname

    def clean(self):
        cleaned = super().clean()
        pw = cleaned.get("password")
        cpw = cleaned.get("confirm_password")
        if pw and cpw and pw != cpw:
            raise forms.ValidationError("Passwords do not match.")
        if pw:
            validate_password(pw)
        return cleaned


class StaffCreateForm(forms.Form):
    username = forms.CharField(min_length=3, max_length=150)
    first_name = forms.CharField(max_length=80)
    last_name = forms.CharField(max_length=80)
    email = forms.EmailField()
    role = forms.ChoiceField(choices=[c for c in User.Role.choices if c[0] != User.Role.GUEST])
    department = forms.CharField(max_length=64)
    password = forms.CharField(widget=forms.PasswordInput)

    def clean_username(self) -> str:
        uname = self.cleaned_data["username"].strip()
        if User.objects.filter(username__iexact=uname).exists():
            raise forms.ValidationError("Username already exists.")
        return uname

    def clean_password(self) -> str:
        pw = self.cleaned_data["password"]
        validate_password(pw)
        return pw


class WorkShiftForm(forms.ModelForm):
    class Meta:
        model = WorkShift
        fields = ["staff", "shift_date", "shift_type", "station", "notes"]


class SelfProfileEditForm(forms.Form):
    """Allows an authenticated user to edit ONLY their own personal details."""

    username = forms.CharField(min_length=3, max_length=150)
    first_name = forms.CharField(max_length=80)
    last_name = forms.CharField(max_length=80)
    email = forms.EmailField()
    phone = forms.CharField(max_length=24, required=False)
    national_id = forms.CharField(max_length=32, required=False)
    new_password = forms.CharField(widget=forms.PasswordInput, required=False)
    confirm_password = forms.CharField(widget=forms.PasswordInput, required=False)

    def __init__(self, *args, current_user: User, **kwargs):
        self.current_user = current_user
        super().__init__(*args, **kwargs)

    def clean_username(self) -> str:
        uname = self.cleaned_data["username"].strip()
        if User.objects.filter(username__iexact=uname).exclude(pk=self.current_user.pk).exists():
            raise forms.ValidationError("اسم المستخدم مستخدم بالفعل.")
        return uname

    def clean(self):
        cleaned = super().clean()
        pw = cleaned.get("new_password") or ""
        cpw = cleaned.get("confirm_password") or ""
        if pw or cpw:
            if pw != cpw:
                raise forms.ValidationError("كلمتا المرور غير متطابقتين.")
            validate_password(pw, user=self.current_user)
        return cleaned


class AdminUserEditForm(forms.Form):
    """Allows System Admin to edit any user account (username, PII, role, active state, password)."""

    username = forms.CharField(min_length=3, max_length=150)
    first_name = forms.CharField(max_length=80, required=False)
    last_name = forms.CharField(max_length=80, required=False)
    email = forms.EmailField(required=False)
    role = forms.ChoiceField(choices=User.Role.choices)
    department = forms.CharField(max_length=64, required=False)
    phone = forms.CharField(max_length=24, required=False)
    national_id = forms.CharField(max_length=32, required=False)
    is_active = forms.BooleanField(required=False)
    new_password = forms.CharField(widget=forms.PasswordInput, required=False)

    def __init__(self, *args, target_user: User, **kwargs):
        self.target_user = target_user
        super().__init__(*args, **kwargs)

    def clean_username(self) -> str:
        uname = self.cleaned_data["username"].strip()
        if User.objects.filter(username__iexact=uname).exclude(pk=self.target_user.pk).exists():
            raise forms.ValidationError("اسم المستخدم مستخدم من حساب آخر.")
        return uname

