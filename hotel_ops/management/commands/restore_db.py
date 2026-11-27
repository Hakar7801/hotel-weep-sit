"""Management command to verify and decrypt an AES-256-GCM encrypted SQLite backup."""
from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.core.management.base import BaseCommand, CommandError

from .backup_db import _derive_backup_key


class Command(BaseCommand):
    help = "Verify and decrypt an AES-256-GCM encrypted SQLite backup file."

    def add_arguments(self, parser):
        parser.add_argument("backup_file", help="Path to the .sqlite3.enc backup file.")
        parser.add_argument("--out", required=True, help="Destination path for the decrypted SQLite file.")

    def handle(self, *args, **options):
        src = Path(options["backup_file"])
        if not src.exists():
            raise CommandError(f"Backup file not found: {src}")
        blob = src.read_bytes()
        if len(blob) < 28:
            raise CommandError("Invalid or truncated encrypted backup file.")

        nonce, ciphertext = blob[:12], blob[12:]
        key = _derive_backup_key()
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, b"aegis-palace-db-v1")
        except Exception as exc:
            raise CommandError(f"Decryption or authentication tag verification failed: {exc}") from exc

        dst = Path(options["out"])
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(plaintext)
        sha = hashlib.sha256(plaintext).hexdigest()
        self.stdout.write(self.style.SUCCESS(f"Verified & restored to {dst} (SHA-256: {sha})"))
