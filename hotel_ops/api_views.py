"""REST API endpoints for Hotel Operations (OAuth2/JWT + Input Validation + Anti-IDOR + Anti-Tampering)."""
from __future__ import annotations

from datetime import date
from decimal import Decimal

from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from security_suite.patterns.proxy import SensitiveResourceProxy
from security_suite.permissions import RoleBasedPermission, get_client_ip

from .models import Booking, Room
from .services import check_in_guest, check_out_guest, create_secure_booking, process_booking_payment, verify_smart_lock_unlock


class RoomListAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        rooms = Room.objects.all()
        return Response(
            [
                {
                    "id": r.pk,
                    "room_number": r.room_number,
                    "room_type": r.room_type,
                    "nightly_rate": str(r.nightly_rate),
                    "status": r.status,
                }
                for r in rooms
            ]
        )


class BookingListCreateAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if request.user.role in {"ADMIN", "MANAGER", "RECEPTIONIST"}:
            qs = Booking.objects.select_related("room", "guest").all()[:50]
        else:
            qs = Booking.objects.select_related("room", "guest").filter(guest=request.user)
        return Response(
            [
                {
                    "id": b.pk,
                    "booking_ref": b.booking_ref,
                    "room_number": b.room.room_number,
                    "status": b.status,
                    "total_amount": str(b.total_amount),
                    "paid_amount": str(b.paid_amount),
                    "balance_due": str(b.balance_due),
                }
                for b in qs
            ]
        )

    def post(self, request):
        ip = get_client_ip(request)
        try:
            room = get_object_or_404(Room, pk=int(request.data["room_id"]))
            check_in = date.fromisoformat(request.data["check_in_date"])
            check_out = date.fromisoformat(request.data["check_out_date"])
            client_price = request.data.get("price") or request.data.get("total_amount")
            booking = create_secure_booking(
                guest=request.user,
                room=room,
                check_in_date=check_in,
                check_out_date=check_out,
                promo_code_str=request.data.get("promo_code", ""),
                ip_address=ip,
                submitted_client_price=Decimal(str(client_price)) if client_price is not None else None,
            )
            return Response(
                {
                    "id": booking.pk,
                    "booking_ref": booking.booking_ref,
                    "total_amount": str(booking.total_amount),
                    "invoice_number": booking.invoice.invoice_number,
                },
                status=status.HTTP_201_CREATED,
            )
        except (KeyError, ValueError, TypeError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class BookingDetailAPIView(APIView):
    """IDOR-protected booking detail endpoint."""

    permission_classes = [IsAuthenticated]

    def get(self, request, booking_id: int):
        ip = get_client_ip(request)
        booking = get_object_or_404(Booking.objects.select_related("room", "invoice"), pk=booking_id)
        proxy = SensitiveResourceProxy(request.user, ip)
        try:
            proxy.authorize_booking_access(booking)
        except Exception as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_403_FORBIDDEN)
        return Response(
            {
                "id": booking.pk,
                "booking_ref": booking.booking_ref,
                "room_number": booking.room.room_number,
                "status": booking.status,
                "total_amount": str(booking.total_amount),
                "paid_amount": str(booking.paid_amount),
                "invoice_signature": booking.invoice.digital_signature,
            }
        )


class BookingPaymentAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, booking_id: int):
        ip = get_client_ip(request)
        booking = get_object_or_404(Booking, pk=booking_id)
        try:
            SensitiveResourceProxy(request.user, ip).authorize_booking_access(booking)
        except Exception as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_403_FORBIDDEN)

        try:
            invoice = process_booking_payment(
                booking=booking,
                actor=request.user,
                provider=request.data.get("provider", "stripe"),
                card_number=request.data.get("card_number", ""),
                exp_month=int(request.data.get("exp_month", 0)),
                exp_year=int(request.data.get("exp_year", 0)),
                cvv=request.data.get("cvv", ""),
                ip_address=ip,
            )
            return Response(
                {
                    "invoice_number": invoice.invoice_number,
                    "status": invoice.status,
                    "transaction_ref": invoice.transaction_ref,
                    "card_last4": invoice.card_last4,
                }
            )
        except (ValueError, TypeError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class SmartLockUnlockAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        ip = get_client_ip(request)
        room = get_object_or_404(Room, room_number=request.data.get("room_number", ""))
        key = request.data.get("key", "")
        ok, msg = verify_smart_lock_unlock(room=room, qr_or_nfc=key, actor=request.user, ip_address=ip)
        return Response({"unlocked": ok, "message": msg}, status=status.HTTP_200_OK if ok else status.HTTP_403_FORBIDDEN)


class CheckInOutAPIView(APIView):
    permission_classes = [RoleBasedPermission]
    allowed_roles = {"ADMIN", "MANAGER", "RECEPTIONIST"}

    def post(self, request, booking_id: int, action: str):
        ip = get_client_ip(request)
        booking = get_object_or_404(Booking, pk=booking_id)
        try:
            if action == "checkin":
                tok = check_in_guest(booking=booking, staff_actor=request.user, ip_address=ip)
                return Response({"status": booking.status, "nfc_uid": tok.nfc_uid, "qr_payload": tok.qr_payload})
            if action == "checkout":
                check_out_guest(booking=booking, staff_actor=request.user, ip_address=ip)
                return Response({"status": booking.status, "locks_revoked": True})
            return Response({"detail": "Unknown action"}, status=status.HTTP_400_BAD_REQUEST)
        except ValueError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
