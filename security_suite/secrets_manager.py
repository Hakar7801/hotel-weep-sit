"""Secrets Management abstraction supporting Environment, HashiCorp Vault, and AWS Secrets Manager."""
from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Optional


class SecretsManager:
    """Centralized Secrets Manager enforcing zero hardcoded secrets in source code."""

    def __init__(self) -> None:
        self.backend = os.getenv("SECRETS_BACKEND", "env").lower()

    def get_secret(self, key: str, default: Optional[str] = None, required: bool = False) -> str:
        """Retrieve a secret from the configured backend (AWS / Vault / Encrypted Env)."""
        value: Optional[str] = None

        if self.backend == "aws":
            value = self._from_aws(key)
        elif self.backend == "vault":
            value = self._from_vault(key)

        if value is None:
            value = os.getenv(key, default)

        if required and not value:
            raise RuntimeError(f"Required secret '{key}' is missing from secrets backend '{self.backend}'.")
        return value or ""

    def _from_aws(self, key: str) -> Optional[str]:
        """Fetch secret from AWS Secrets Manager if boto3 is configured."""
        secret_name = os.getenv("AWS_SECRET_NAME", "")
        if not secret_name:
            return None
        try:
            import boto3  # type: ignore

            client = boto3.client("secretsmanager")
            resp = client.get_secret_value(SecretId=secret_name)
            payload = json.loads(resp.get("SecretString", "{}"))
            return payload.get(key)
        except Exception:
            return None

    def _from_vault(self, key: str) -> Optional[str]:
        """Fetch secret from HashiCorp Vault KV v2 if VAULT_ADDR/VAULT_TOKEN are set."""
        addr = os.getenv("VAULT_ADDR")
        token = os.getenv("VAULT_TOKEN")
        if not addr or not token:
            return None
        try:
            import urllib.request

            req = urllib.request.Request(
                f"{addr.rstrip('/')}/v1/secret/data/aegis-palace",
                headers={"X-Vault-Token": token},
            )
            with urllib.request.urlopen(req, timeout=2) as resp:  # nosec B310 - internal Vault URL
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("data", {}).get("data", {}).get(key)
        except Exception:
            return None


@lru_cache(maxsize=1)
def get_secrets_manager() -> SecretsManager:
    return SecretsManager()
