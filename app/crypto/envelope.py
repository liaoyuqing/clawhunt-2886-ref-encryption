"""Envelope encryption for sensitive fields (bank account, ID number, phone).

Design:
- A random 256-bit data-encryption key (DEK) is generated for every value.
- The plaintext is encrypted with AES-256-GCM under the DEK.
- The DEK is wrapped (encrypted) with the versioned key-encryption key (KEK)
  taken from the environment, again with AES-256-GCM.
- The stored token is a self-describing envelope that carries the key_version,
  the wrapped DEK and the data ciphertext. Decryption therefore needs only the
  KEK for that version, which is what makes rotation possible: re-wrap the DEK
  under a new KEK (or re-encrypt with a fresh DEK) without touching anything else.

Every ciphertext carries its own key_version, so a database dump alone is
useless without the master keys, and old rows remain decryptable during a
rotation window while both versions exist in REF_MASTER_KEYS.
"""
from __future__ import annotations

import base64
import json
import os
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if TYPE_CHECKING:
    from app.config import Settings

_TOKEN_PREFIX = "refenc1:"
_NONCE_LEN = 12
_KEY_LEN = 32


class DecryptionError(RuntimeError):
    pass


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _aad(version: int, kind: str) -> bytes:
    # Bind the ciphertext to its key version and field kind so a token cannot
    # be replayed across fields or downgraded without detection.
    return ("ref-field|v=%d|kind=%s" % (version, kind)).encode("utf-8")


def _wrap_aad(version: int) -> bytes:
    return ("ref-dek|v=%d" % version).encode("utf-8")


def encrypt_field(plaintext, settings, *, kind="generic", version=None):
    """Encrypt one sensitive value into a versioned envelope token.

    Returns None for None input so nullable columns keep working. The token is
    a compact JSON blob prefixed with refenc1: and is safe to store as text.

    `version` pins which key-encryption key is used. It defaults to
    settings.active_key_version, which is correct for ordinary writes. The
    rotation script passes the *target* version explicitly: a rotation that
    starts before REF_ACTIVE_KEY_VERSION is bumped must still seal with the
    target KEK, otherwise a row could be stamped with the target version while
    its ciphertext stayed under the old KEK.

    `version` must already exist in `settings.master_keys`: an unknown version
    raises `ConfigError` from `settings.kek()` before any ciphertext is
    produced, so a caller can never seal data under a key that is not loaded.
    """
    if plaintext is None:
        return None
    if not isinstance(plaintext, str):
        raise TypeError("plaintext must be str or None")
    if version is None:
        version = settings.active_key_version
    else:
        version = int(version)
    kek = settings.kek(version)

    dek = AESGCM.generate_key(bit_length=_KEY_LEN * 8)
    data_nonce = os.urandom(_NONCE_LEN)
    data_ct = AESGCM(dek).encrypt(data_nonce, plaintext.encode("utf-8"), _aad(version, kind))

    wrap_nonce = os.urandom(_NONCE_LEN)
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, _wrap_aad(version))

    payload = {
        "v": version,
        "kind": kind,
        "dn": _b64e(data_nonce),
        "dc": _b64e(data_ct),
        "wn": _b64e(wrap_nonce),
        "wd": _b64e(wrapped_dek),
    }
    blob = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return _TOKEN_PREFIX + _b64e(blob.encode("utf-8"))


def decode_envelope(token: str) -> dict:
    """Parse an envelope token and return its payload (for rotation/audit)."""
    if not isinstance(token, str) or not token.startswith(_TOKEN_PREFIX):
        raise DecryptionError("not a refenc1 envelope token")
    try:
        blob = _b64d(token[len(_TOKEN_PREFIX):])
        payload = json.loads(blob.decode("utf-8"))
    except Exception as exc:
        raise DecryptionError("malformed envelope token") from exc
    for field in ("v", "dn", "dc", "wn", "wd"):
        if field not in payload:
            raise DecryptionError("envelope missing field " + field)
    return payload


def key_version_of(token: str) -> int:
    """Return the key_version embedded in an envelope token."""
    return int(decode_envelope(token)["v"])


def decrypt_field(token, settings):
    """Decrypt an envelope token back to plaintext, using the embedded key_version."""
    if token is None:
        return None
    payload = decode_envelope(token)
    version = int(payload["v"])
    kind = payload.get("kind", "generic")
    try:
        kek = settings.kek(version)
    except Exception as exc:
        raise DecryptionError("master key for version %d is not available" % version) from exc
    try:
        wrap_nonce = _b64d(payload["wn"])
        wrapped_dek = _b64d(payload["wd"])
        data_nonce = _b64d(payload["dn"])
        data_ct = _b64d(payload["dc"])
    except Exception as exc:
        raise DecryptionError("malformed envelope payload") from exc
    try:
        dek = AESGCM(kek).decrypt(wrap_nonce, wrapped_dek, _wrap_aad(version))
        plaintext = AESGCM(dek).decrypt(data_nonce, data_ct, _aad(version, kind))
    except InvalidTag as exc:
        raise DecryptionError("authentication failed: wrong key or tampered token") from exc
    return plaintext.decode("utf-8")
