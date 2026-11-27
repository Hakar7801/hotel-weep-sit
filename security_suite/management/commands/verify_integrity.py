"""Management command for OWASP #8 Software & Data Integrity (HMAC-SHA256 code signing manifest)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from security_suite.crypto import get_crypto_engine
from security_suite.models import AuditLog


TRACKED_DIRS = ("hotel_core", "security_suite", "hotel_ops")


def _collect_file_hashes(base_dir: Path) -> dict[str, str]:
    hashes_map: dict[str, str] = {}
    for folder in TRACKED_DIRS:
        root = base_dir / folder
        if not root.exists():
            continue
        for file_path in sorted(root.rglob("*.py")):
            if "__pycache__" in file_path.parts:
                continue
            rel = file_path.relative_to(base_dir).as_posix()
            hashes_map[rel] = hashlib.sha256(file_path.read_bytes()).hexdigest()
    return hashes_map


class Command(BaseCommand):
    help = "Generate or verify an HMAC-SHA256 signed integrity manifest for core Django security modules."

    def add_arguments(self, parser):
        parser.add_argument(
            "--generate",
            action="store_true",
            help="Generate/update the signed integrity manifest.",
        )

    def handle(self, *args, **options):
        base_dir = Path(settings.BASE_DIR)
        manifest_path = base_dir / "logs" / "code_integrity_manifest.json"
        crypto = get_crypto_engine()
        current_hashes = _collect_file_hashes(base_dir)
        canonical = json.dumps(current_hashes, sort_keys=True)

        if options["generate"] or not manifest_path.exists():
            signature = crypto.sign_payload(canonical)
            payload = {"files": current_hashes, "hmac_sha256": signature}
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            AuditLog.record(
                actor=None,
                action="CODE_MANIFEST_SIGNED",
                resource=manifest_path.name,
                status="SUCCESS",
                details={"file_count": len(current_hashes)},
            )
            self.stdout.write(self.style.SUCCESS(f"Signed integrity manifest for {len(current_hashes)} files."))
            return

        stored = json.loads(manifest_path.read_text(encoding="utf-8"))
        stored_canonical = json.dumps(stored.get("files", {}), sort_keys=True)
        if not crypto.verify_signature(stored_canonical, stored.get("hmac_sha256", "")):
            raise CommandError("Integrity manifest HMAC signature is INVALID (possible tampering)!")

        mismatches = [
            path
            for path, digest in stored.get("files", {}).items()
            if current_hashes.get(path) != digest
        ]
        if mismatches:
            raise CommandError(f"Integrity mismatch detected in: {', '.join(mismatches)}")

        self.stdout.write(self.style.SUCCESS(f"All {len(current_hashes)} tracked Python modules passed HMAC integrity check."))
