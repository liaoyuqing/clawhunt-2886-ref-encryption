"""Offline self-check for the crypto primitives (no database, no pytest).

Exercises the same code paths the AC tests use, but without PostgreSQL: it is
the quickest way for a reviewer to confirm that encryption, key-version
binding, masking and HMAC behave as documented. Run::

    python scripts/offline_selfcheck.py

Every case prints CASE / EXPECT / ACTUAL; the last line is
OFFLINE_SELFCHECK_OK on success (exit code 0) or OFFLINE_SELFCHECK_FAILED
(exit code 1). Database rotation evidence still comes from the PG16 CLI log.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import ConfigError, Settings  # noqa: E402
from app.crypto.envelope import (  # noqa: E402
    DecryptionError,
    decrypt_field,
    encrypt_field,
    key_version_of,
)
from app.crypto.hmac_hash import hmac_phone_hash  # noqa: E402
from app.crypto.mask import mask_field  # noqa: E402

FAILURES: list[str] = []


def _settings(keys: dict[int, bytes], active: int = 1, hmac_key: bytes | None = None) -> Settings:
    return Settings(
        master_keys=keys,
        active_key_version=active,
        phone_hmac_key=hmac_key or os.urandom(32),
    )


def check(name: str, expected, actual) -> None:
    ok = expected == actual
    if not ok:
        FAILURES.append(name)
    print("CASE=%s EXPECT=%r ACTUAL=%r %s" % (name, expected, actual, "PASS" if ok else "FAIL"))


def check_raises(name: str, expected_exc: type[BaseException], fn) -> None:
    try:
        fn()
    except expected_exc as exc:
        print("CASE=%s EXPECT=%s ACTUAL=%s: %s PASS" % (name, expected_exc.__name__, type(exc).__name__, exc))
    except BaseException as exc:  # noqa: BLE001 - report, do not crash the run
        FAILURES.append(name)
        print("CASE=%s EXPECT=%s ACTUAL=%s: %s FAIL" % (name, expected_exc.__name__, type(exc).__name__, exc))
    else:
        FAILURES.append(name)
        print("CASE=%s EXPECT=%s ACTUAL=no exception FAIL" % (name, expected_exc.__name__))


def _reseal_with_truncated_ciphertext(token: str) -> str:
    """Flip one byte of the data ciphertext, keeping the envelope well-formed."""
    prefix, blob = token.split(":", 1)
    payload = json.loads(base64.b64decode(blob))
    raw = bytearray(base64.b64decode(payload["dc"]))
    raw[0] ^= 0x01
    payload["dc"] = base64.b64encode(bytes(raw)).decode("ascii")
    return prefix + ":" + base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


def main() -> int:
    v1, v2 = os.urandom(32), os.urandom(32)
    hmac_key = os.urandom(32)
    settings = _settings({1: v1, 2: v2}, active=1, hmac_key=hmac_key)
    other = _settings({1: os.urandom(32), 2: v2}, active=1)
    v1_only = _settings({1: v1}, active=1)

    # 1. round trip + envelope shape + embedded version
    bank = "1234567890123456"
    token = encrypt_field(bank, settings, kind="bank_account")
    check("roundtrip_plaintext", bank, decrypt_field(token, settings))
    check("envelope_prefix", True, token.startswith("refenc1:"))
    check("roundtrip_key_version", 1, key_version_of(token))

    # 2. a token cannot be opened by a different KEK
    check_raises("wrong_kek_rejected", DecryptionError, lambda: decrypt_field(token, other))

    # 3. an explicit version pins the key: v2 ciphertext needs v2 loaded
    token_v2 = encrypt_field(bank, settings, kind="bank_account", version=2)
    check("explicit_version_tag", 2, key_version_of(token_v2))
    check("explicit_version_decrypts_with_target", bank, decrypt_field(token_v2, settings))
    check_raises("v2_token_unreadable_with_only_v1", DecryptionError, lambda: decrypt_field(token_v2, v1_only))

    # 4. masking rules for the three sensitive field kinds
    check("mask_bank_account", "************3456", mask_field(bank, "bank_account"))
    check("mask_id_number", "1****************4", mask_field("110101199001011234", "id_number"))
    check("mask_phone", "138****8000", mask_field("13800138000", "phone"))

    # 5. HMAC: deterministic, normalised, key-dependent, never reversible
    h1 = hmac_phone_hash("13800138000", settings)
    h2 = hmac_phone_hash("138-0013-8000", settings)
    h3 = hmac_phone_hash("13800138000", other)
    check("hmac_is_64_hex", True, len(h1) == 64 and all(c in "0123456789abcdef" for c in h1))
    check("hmac_normalises_punctuation", h1, h2)
    check("hmac_changes_with_key", False, h1 == h3)
    check("hmac_not_reversible", False, "13800138000" in h1)

    # 6. tampering is detected by AES-GCM (no plaintext oracle)
    check_raises(
        "tampered_ciphertext_rejected",
        DecryptionError,
        lambda: decrypt_field(_reseal_with_truncated_ciphertext(token), settings),
    )

    # 7. sealing under a version that is not loaded fails loudly
    check_raises(
        "unknown_version_raises_configerror",
        ConfigError,
        lambda: encrypt_field("x", settings, version=3),
    )

    if FAILURES:
        print("FAILED_CASES=%d %s" % (len(FAILURES), ",".join(FAILURES)))
        print("OFFLINE_SELFCHECK_FAILED")
        return 1
    print("OFFLINE_SELFCHECK_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
