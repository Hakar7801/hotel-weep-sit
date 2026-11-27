"""Forms for Booking, PCI-DSS Tokenized Checkout, Restaurant POS, and Additional Services."""
from __future__ import annotations

from django import forms

from .models import AdditionalServiceCatalog, Booking, MenuItem, PromoCode, Room, SiteSettings


class BookingCreateForm(forms.Form):
    room_id = forms.IntegerField(min_value=1)
    check_in_date = forms.DateField(widget=forms.DateInput(attrs={"type": "date"}))
    check_out_date = forms.DateField(widget=forms.DateInput(attrs={"type": "date"}))
    channel = forms.ChoiceField(choices=Booking.Channel.choices, initial=Booking.Channel.ONLINE)
    promo_code = forms.CharField(max_length=32, required=False)
    special_requests = forms.CharField(max_length=255, required=False)


class PaymentForm(forms.Form):
    provider = forms.ChoiceField(choices=[("stripe", "Stripe (PCI-DSS Tokenized)"), ("paypal", "PayPal Checkout")])
    card_number = forms.CharField(min_length=13, max_length=23)
    exp_month = forms.IntegerField(min_value=1, max_value=12)
    exp_year = forms.IntegerField(min_value=2025, max_value=2040)
    cvv = forms.CharField(min_length=3, max_length=4, widget=forms.PasswordInput)
    amount = forms.DecimalField(max_digits=10, decimal_places=2, required=False)


class SiteSettingsForm(forms.ModelForm):
    class Meta:
        model = SiteSettings
        fields = [
            "hotel_name_ar",
            "hotel_name_en",
            "tagline",
            "hero_title",
            "hero_subtitle",
            "contact_email",
            "contact_phone",
            "footer_text",
            "vat_percent",
        ]


class RoomManageForm(forms.ModelForm):
    class Meta:
        model = Room
        fields = ["room_number", "room_type", "floor", "nightly_rate", "capacity", "status", "amenities", "description"]


class MenuItemManageForm(forms.ModelForm):
    class Meta:
        model = MenuItem
        fields = ["name_ar", "name", "category", "price", "stock_qty", "is_available"]


class AdditionalServiceManageForm(forms.ModelForm):
    class Meta:
        model = AdditionalServiceCatalog
        fields = ["name_ar", "name", "category", "unit_price", "duration_label", "is_active"]


class PromoCodeManageForm(forms.ModelForm):
    class Meta:
        model = PromoCode
        fields = ["code", "description", "discount_percent", "valid_until", "max_uses", "is_active"]
