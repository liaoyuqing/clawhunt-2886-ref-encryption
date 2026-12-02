"""Round-trip and integrity tests for envelope encryption."""
from __future__ import annotations

import pytest

from app.crypto.envelope import (
    DecryptionError,
    decode_envelope,
    decrypt_field,
    encrypt_field,
    key_version_of,
)


def test_roundtrip_returns_original(settings):
    token = encrypt_field("1234567890123456", settings, kind="bank_account")
    assert token != "1234567890123456"
    assert decrypt_field(token, settings) == "1234567890123456"


def test_token_carries_key_version(settings):
    token = encrypt_field("13800138000", settings, kind="phone")
    assert key_version_of(token) == 1
    env = decode_envelope(token)
    assert env["kind"] == "phone"


def test_two_encryptions_differ_nondeterministic(settings):
    a = encrypt_field("same-value", settings)
    b = encrypt_field("same-value", settings)
    assert a != b  # random DEK + nonce per call
    assert decrypt_field(a, settings) == decrypt_field(b, settings)


def test_none_passthrough(settings):
    assert encrypt_field(None, settings) is None
    assert decrypt_field(None, settings) is None


def test_tampered_token_fails_authentication(settings):
    token = encrypt_field("sensitive", settings)
    # flip a character in the payload
    idx = len(token) - 10
    bad = token[:idx] + ("A" if token[idx] != "A" else "B") + token[idx + 1:]
    with pytest.raises(DecryptionError):
        decrypt_field(bad, settings)


def test_wrong_key_fails(settings):
    token = encrypt_field("sensitive", settings)
    from app.config import Settings
    other = Settings(master_keys={1: b"\x00" * 32}, active_key_version=1, phone_hmac_key=b"\x01" * 32)
    with pytest.raises(DecryptionError):
        decrypt_field(token, other)
