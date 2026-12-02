"""Deterministic HMAC-SHA256 hashing for phone-number deduplication.

Phone numbers must be searchable for duplicates without storing them in the
clear and without decrypting every row. A keyed hash (HMAC-SHA256) with a key
read from the environment gives a stable, non-reversible fingerprint.
"""
from __future__ import annotations

import hashlib
import hmac
import re

_PHONE_CLEAN = re.compile(r"[\s\-()]")


def normalize_phone(phone: str) -> str:
    """Strip separators so formatting differences do not defeat deduplication."""
    if phone is None:
        raise ValueError("phone must not be None")
    return _PHONE_CLEAN.sub("", phone.strip())


def hmac_phone_hash(phone: str, settings) -> str:
    """Return a hex HMAC-SHA256 of the normalised phone using the env key."""
    normalized = normalize_phone(phone)
    digest = hmac.new(settings.phone_hmac_key, normalized.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()
