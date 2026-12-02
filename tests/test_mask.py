"""Masking rules tests."""
from __future__ import annotations

import pytest

from app.crypto.mask import mask_field


def test_bank_account_shows_last4():
    assert mask_field("1234567890123456", "bank_account") == "************3456"


def test_id_number_shows_first_and_last():
    out = mask_field("110101199001011234", "id_number")
    assert out[0] == "1"
    assert out[-1] == "4"
    assert out[1:-1] == "*" * (len("110101199001011234") - 2)


def test_phone_shows_first3_last4():
    assert mask_field("13800138000", "phone") == "138****8000"


def test_unknown_kind_raises():
    with pytest.raises(ValueError):
        mask_field("whatever", "email")


def test_none_passthrough():
    assert mask_field(None, "phone") is None


def test_short_values_not_fully_revealed():
    assert mask_field("12", "bank_account") != "12"
