"""HMAC phone-hash tests."""
from __future__ import annotations

from app.crypto.hmac_hash import hmac_phone_hash, normalize_phone


def test_hash_is_stable(settings):
    a = hmac_phone_hash("13800138000", settings)
    b = hmac_phone_hash("13800138000", settings)
    assert a == b
    assert len(a) == 64


def test_formatting_normalised(settings):
    assert hmac_phone_hash("138-0013-8000", settings) == hmac_phone_hash("13800138000", settings)
    assert normalize_phone("138 0013 8000") == "13800138000"


def test_different_phones_differ(settings):
    assert hmac_phone_hash("13800138000", settings) != hmac_phone_hash("13900139000", settings)


def test_different_key_differ(settings):
    from app.config import Settings
    other = Settings(master_keys=dict(settings.master_keys), active_key_version=1, phone_hmac_key=b"\x02" * 32)
    assert hmac_phone_hash("13800138000", settings) != hmac_phone_hash("13800138000", other)
