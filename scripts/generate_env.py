"""Generate a cryptographically strong .env file for local development (gitignored)."""
from __future__ import annotations

import base64
from pathlib import Path
import secrets


def main() -> None:
    base_dir = Path(__file__).resolve().parent.parent
    env_path = base_dir / ".env"

    secret_key = secrets.token_urlsafe(54)
    field_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    hmac_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    pg_pass = secrets.token_urlsafe(24)

    content = f"""# Auto-generated cryptographic secrets for Aegis Palace (NEVER commit .env to Git)
# To switch to strict HTTPS production mode behind Nginx/Docker, set:
#   DJANGO_ENV=production
#   DJANGO_DEBUG=False

DJANGO_ENV=development
DJANGO_DEBUG=True
DJANGO_SECRET_KEY={secret_key}
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1,testserver,aegispalace.sa

# AES-256-GCM Master Key & HMAC-SHA256 Integrity Key
FIELD_ENCRYPTION_KEY={field_key}
AUDIT_HMAC_KEY={hmac_key}

# Local SQLite by default; set USE_POSTGRES=True in Docker/Production
USE_POSTGRES=False
POSTGRES_DB=aegis_hotel_db
POSTGRES_USER=aegis_app
POSTGRES_PASSWORD={pg_pass}
POSTGRES_HOST=db
POSTGRES_PORT=5432

# Redis URL (optional locally; active in Docker Compose)
REDIS_URL=

# Secrets Backend: env | vault | aws
SECRETS_BACKEND=env

# Payment Gateway Keys (leave empty for Sandbox; paste live/test keys when ready)
PAYMENT_GATEWAY_PROVIDER=stripe
STRIPE_API_KEY=
PAYPAL_CLIENT_ID=
PAYPAL_CLIENT_SECRET=

# Allowed External Webhook / Gateway Hosts (OWASP #10 SSRF Whitelist)
SSRF_ALLOWED_HOSTS=api.stripe.com,api-m.sandbox.paypal.com,hooks.aegis-palace.local
"""
    env_path.write_text(content, encoding="utf-8")
    print(f"Generated strong cryptographic .env at: {env_path}")


if __name__ == "__main__":
    main()
