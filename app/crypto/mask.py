"""Display masking for sensitive fields.

Rules (from the requirement):
- bank_account: show only the last 4 characters, mask everything before.
- id_number: show only the first and the last character, mask the middle.
- phone: show the first 3 and the last 4 characters, mask the middle.

Masking takes the already-decrypted value in memory and never logs the input.
"""
from __future__ import annotations

_MASK_CHAR = "*"


def _short_mask(value: str, keep_tail: int) -> str:
    # For values too short to keep both ends, reveal at most the tail and mask
    # the rest so the full value is never returned.
    n = len(value)
    tail = max(0, min(keep_tail, n - 1))
    return _MASK_CHAR * (n - tail) + (value[n - tail:] if tail else "")


def _mask_bank_account(value: str) -> str:
    n = len(value)
    if n <= 4:
        return _short_mask(value, n - 1)
    return _MASK_CHAR * (n - 4) + value[-4:]


def _mask_id_number(value: str) -> str:
    n = len(value)
    if n <= 2:
        return _MASK_CHAR * n
    return value[0] + _MASK_CHAR * (n - 2) + value[-1]


def _mask_phone(value: str) -> str:
    n = len(value)
    if n > 7:
        return value[:3] + _MASK_CHAR * (n - 7) + value[-4:]
    return _short_mask(value, 4)


_MASKERS = {
    "bank_account": _mask_bank_account,
    "id_number": _mask_id_number,
    "phone": _mask_phone,
}


def mask_field(value, kind):
    """Return a masked representation of value for the given field kind.

    kind must be one of bank_account, id_number or phone. Unknown kinds raise
    ValueError so a new sensitive field cannot silently be shown in the clear.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    try:
        masker = _MASKERS[kind]
    except KeyError as exc:
        raise ValueError("unknown mask kind: %r" % (kind,)) from exc
    return masker(value)
