"""Runtime configuration. All secrets are read from environment variables only.

No value here is a key literal: the module only reads environment variables and
validates their presence/shape. Nothing is hardcoded.
"""
from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field


class ConfigError(RuntimeError):
    pass


def _b64decode_32(value: str, name: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ConfigError(f"{name} must be valid base64") from exc
    if len(raw) != 32:
        raise ConfigError(f"{name} must decode to exactly 32 bytes (AES-256)")
    return raw


@dataclass(frozen=True)
class Settings:
    master_keys: dict[int, bytes]
    active_key_version: int
    phone_hmac_key: bytes
    kms_provider: str = "env"
    database_url: str | None = None

    def kek(self, version: int) -> bytes:
        if version not in self.master_keys:
            raise ConfigError(f"unknown key_version {version}; known={sorted(self.master_keys)}")
        return self.master_keys[version]


def _load_master_keys() -> dict[int, bytes]:
    """Load the versioned master-key map from environment.

    Accepted shape: REF_MASTER_KEYS is a JSON object {\"1\": \"<base64>\", ...}.
    The values are unwrapped later per record; the master key never touches disk.
    """
    raw = os.environ.get("REF_MASTER_KEYS", "").strip()
    if not raw:
        raise ConfigError("REF_MASTER_KEYS is not set (expected JSON map of version->base64 key)")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError("REF_MASTER_KEYS must be a JSON object") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise ConfigError("REF_MASTER_KEYS must be a non-empty JSON object")
    keys: dict[int, bytes] = {}
    for ver_str, b64 in parsed.items():
        try:
            ver = int(ver_str)
        except ValueError as exc:
            raise ConfigError(f"key version {ver_str!r} is not an integer") from exc
        if not isinstance(b64, str):
            raise ConfigError(f"master key for version {ver} must be a base64 string")
        keys[ver] = _b64decode_32(b64, f"REF_MASTER_KEYS[{ver}]")
    return keys


def load_settings() -> Settings:
    master_keys = _load_master_keys()
    active_raw = os.environ.get("REF_ACTIVE_KEY_VERSION", "").strip()
    if not active_raw:
        raise ConfigError("REF_ACTIVE_KEY_VERSION is not set")
    try:
        active = int(active_raw)
    except ValueError as exc:
        raise ConfigError("REF_ACTIVE_KEY_VERSION must be an integer") from exc
    if active not in master_keys:
        raise ConfigError(f"active key version {active} is not present in REF_MASTER_KEYS")
    hmac_raw = os.environ.get("REF_PHONE_HMAC_KEY", "").strip()
    if not hmac_raw:
        raise ConfigError("REF_PHONE_HMAC_KEY is not set")
    hmac_key = _b64decode_32(hmac_raw, "REF_PHONE_HMAC_KEY")
    provider = os.environ.get("REF_KMS_PROVIDER", "env").strip() or "env"
    if provider != "env":
        raise ConfigError(f"unsupported REF_KMS_PROVIDER={provider!r}; only 'env' is supported in-process")
    return Settings(
        master_keys=master_keys,
        active_key_version=active,
        phone_hmac_key=hmac_key,
        kms_provider=provider,
        database_url=os.environ.get("DATABASE_URL") or None,
    )
