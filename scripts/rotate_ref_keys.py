"""Idempotent, resumable KEK rotation for the payee encrypted fields.

What rotation does:
  For every payee whose row-level key_version is older than the target version,
  re-encrypt its three sensitive columns and set key_version to the target.
  Envelope re-encryption decrypts with the embedded old KEK (proving the value
  is intact), then re-encrypts with a fresh DEK sealed by the *target* KEK.

Which rows are covered:
  Every row in ref_payees, including rows that are soft-deleted
  (deleted_at IS NOT NULL). A soft-deleted payee is still an encrypted record
  that must keep decrypting after a master-key rotation, so it is rotated too
  and it is counted by the "remaining old version" statistic.

Why the target key is passed explicitly:
  encrypt_field() defaults to settings.active_key_version. During a rotation the
  operator usually bumps REF_ACTIVE_KEY_VERSION only after the sweep finishes, so
  relying on the active version would stamp rows with the target version while
  the ciphertext was still sealed by the old KEK -- rows that then fail to
  decrypt once the old key leaves REF_MASTER_KEYS. This script therefore seals
  with version=target_version and asserts the written token really carries that
  version, so "row.key_version" and "ciphertext key version" cannot diverge.

Why it is resumable:
  The cursor is the persisted key_version column. Work is committed in small
  batches; the target version must already be present in REF_MASTER_KEYS, so
  once every row has key_version == target the loop is a no-op. If the process
  is killed mid-run, the in-flight batch rolls back and re-running simply
  continues with the rows still on the old version.

Usage:
  python scripts/rotate_ref_keys.py --target-version 2
  python scripts/rotate_ref_keys.py --target-version 2 --batch 200

Exit codes: 0 all rows on the target version, 2 verification found rows or
tokens still on another version (re-run), 3 the target version is not configured.

The master keys come only from the environment (REF_MASTER_KEYS), never a file.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# "python scripts/rotate_ref_keys.py" puts the scripts/ directory on sys.path,
# not the repository root, so make the app package importable from either form.
_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.config import load_settings
from app.crypto.envelope import decode_envelope, decrypt_field, encrypt_field, key_version_of
from app.db import init_engine
from app.models import Payee


SENSITIVE_COLUMNS = ("bank_account_encrypted", "id_number_encrypted", "phone_encrypted")


def _rotate_row(payee, settings, target_version):
    """Re-encrypt one row's sensitive columns, sealed by the target KEK.

    The written token is checked against target_version before it is stored, so
    a row can never be marked with a version its ciphertext does not use.
    """
    for col in SENSITIVE_COLUMNS:
        token = getattr(payee, col)
        if token is None:
            continue
        kind = decode_envelope(token).get("kind", "generic")
        plaintext = decrypt_field(token, settings)
        new_token = encrypt_field(plaintext, settings, kind=kind, version=target_version)
        if key_version_of(new_token) != target_version:
            raise RuntimeError(
                "refusing to store a token sealed by version %s while rotating to %s"
                % (key_version_of(new_token), target_version)
            )
        setattr(payee, col, new_token)
    payee.key_version = target_version


def _pending(base_select, target_version):
    """Rows still to rotate: every row not yet on the target version.

    Soft-deleted rows are included on purpose (no deleted_at filter).
    """
    return base_select.where(Payee.key_version != target_version)


def rotate(
    session_factory,
    settings,
    target_version,
    *,
    batch_size=100,
    fail_after=None,
    on_progress=None,
):
    """Rotate every row (soft-deleted included) to target_version.

    Returns (processed, remaining) where remaining counts all rows whose
    key_version is still different from target_version.
    """
    target_version = int(target_version)
    if target_version not in settings.master_keys:
        raise SystemExit(
            "target version %d is not present in REF_MASTER_KEYS; add it before rotating" % target_version
        )

    processed = 0
    last_id = None
    while True:
        with session_factory() as db:
            stmt = _pending(select(Payee), target_version).order_by(Payee.id).limit(batch_size)
            if last_id is not None:
                stmt = stmt.where(Payee.id > last_id)
            rows = list(db.execute(stmt).scalars())
            if not rows:
                break
            for payee in rows:
                _rotate_row(payee, settings, target_version)
                processed += 1
                if fail_after is not None and processed >= fail_after:
                    # Simulate a hard interruption BEFORE commit so this whole
                    # batch rolls back and the next run must resume.
                    raise RuntimeError("simulated interruption after %d rows" % processed)
            db.commit()
            last_id = rows[-1].id
            if on_progress:
                on_progress(processed)
    with session_factory() as db:
        remaining = db.execute(
            _pending(select(func.count()).select_from(Payee), target_version)
        ).scalar_one()
    return processed, remaining


def verify(session_factory, target_version):
    """Post-rotation self check over every row, soft-deleted included.

    Returns (rows_off_version, tokens_off_version). Both must be 0: the first
    counts columns still stamped with another version, the second catches rows
    that were stamped with the target version while a token's ciphertext stayed
    under a different KEK.
    """
    target_version = int(target_version)
    rows_off = 0
    tokens_off = 0
    with session_factory() as db:
        for payee in db.execute(select(Payee)).scalars():
            if int(payee.key_version) != target_version:
                rows_off += 1
            for col in SENSITIVE_COLUMNS:
                token = getattr(payee, col)
                if token is None:
                    continue
                if key_version_of(token) != target_version:
                    tokens_off += 1
    return rows_off, tokens_off


def main(argv=None):
    parser = argparse.ArgumentParser(description="Rotate payee envelope-encryption KEKs")
    parser.add_argument("--target-version", type=int, required=True)
    parser.add_argument("--batch", type=int, default=100)
    parser.add_argument("--fail-after", type=int, default=None,
                        help="test hook: abort after N rows before the next commit")
    args = parser.parse_args(argv)
    settings = load_settings()
    if args.target_version not in settings.master_keys:
        print("target version %d is not present in REF_MASTER_KEYS" % args.target_version, file=sys.stderr)
        return 3
    engine = init_engine()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    processed, remaining = rotate(factory, settings, args.target_version, batch_size=args.batch,
                                  fail_after=args.fail_after)
    rows_off, tokens_off = verify(factory, args.target_version)
    print("rotated_rows=%d remaining_old_version=%d rows_off_version=%d tokens_off_version=%d target_version=%d"
          % (processed, remaining, rows_off, tokens_off, args.target_version))
    return 0 if remaining == 0 and rows_off == 0 and tokens_off == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
