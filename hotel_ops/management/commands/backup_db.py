"""Management command to create an AES-256-GCM encrypted backup of the local SQLite database."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from security_suite.models import AuditLog
from security_suite.secrets_manager import get_secrets_manager


def _derive_backup_key() -> bytes:
    raw = get_secrets_manager().get_secret(
        "FIELD_ENCRYPTION_KEY",
        default="aegis-palace-dev-aes256-master-key-change-in-prod",
    )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"aegis-palace-backup-salt",
        info=b"sqlite-encrypted-backup",
    )
    return hkdf.derive(raw.encode("utf-8"))


class Command(BaseCommand):
    help = "Create an AES-256-GCM encrypted backup of the local SQLite database with SHA-256 integrity manifest."

    def add_arguments(self, parser):
        parser.add_argument(
            "--output-dir",
            default=str(Path(settings.BASE_DIR) / "backups"),
            help="Directory to write the encrypted backup file.",
        )

    def handle(self, *args, **options):
        db_cfg = settings.DATABASES["default"]
        if "sqlite3" not in db_cfg["ENGINE"]:
            raise CommandError("Local encrypted backup command targets SQLite; use pg_dump + GPG/KMS for PostgreSQL.")

        db_path = Path(db_cfg["NAME"])
        if not db_path.exists():
            raise CommandError(f"Database file not found: {db_path}")

        out_dir = Path(options["output_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)

        plaintext = db_path.read_bytes()
        sha256_plain = hashlib.sha256(plaintext).hexdigest()

        key = _derive_backup_key()
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"aegis-palace-db-v1")

        stamp = timezone.now().strftime("%Y%m%d_%H%M%S")
        enc_path = out_dir / f"aegis_db_{stamp}.sqlite3.enc"
        enc_path.write_bytes(nonce + ciphertext)

        manifest = {
            "backup_file": enc_path.name,
            "cipher": "AES-256-GCM",
            "created_at": timezone.now().isoformat(),
            "plaintext_sha256": sha256_plain,
            "ciphertext_sha256": hashlib.sha256(nonce + ciphertext).hexdigest(),
            "size_bytes": len(plaintext),
        }
        manifest_path = out_dir / f"aegis_db_{stamp}.manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        AuditLog.record(
            actor=None,
            action="DATABASE_ENCRYPTED_BACKUP",
            resource=enc_path.name,
            status="SUCCESS",
            details={"cipher": "AES-256-GCM", "sha256": sha256_plain[:16]},
        )
        self.stdout.write(self.style.SUCCESS(f"Encrypted backup saved to: {enc_path}"))
        self.stdout.write(self.style.SUCCESS(f"Integrity manifest saved to: {manifest_path}"))
