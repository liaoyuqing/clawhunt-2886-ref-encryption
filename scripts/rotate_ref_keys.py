"""Idempotent, resumable KEK rotation for the payee encrypted fields.

What rotation does:
  For every payee whose row-level key_version is older than the target version,
  re-encrypt its three sensitive columns and set key_version to the target.
  Envelope re-encryption decrypts with the embedded old KEK (proving the value
  is intact), then re-encrypts with a fresh DEK under the target KEK.

Why it is resumable:
  The cursor is the persisted key_version column. Work is committed in small
  batches; the target version is always an existing master key, so once every
  row has key_version == target the loop is a no-op. If the process is killed
  mid-run, re-running simply continues from the rows still on the old version.

Usage:
  python scripts/rotate_ref_keys.py --target-version 2
  python scripts/rotate_ref_keys.py --target-version 2 --batch 200

The master keys come only from the environment (REF_MASTER_KEYS), never a file.
"""
from __future__ import annotations

import argparse
import sys
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from app.config import load_settings
from app.crypto.envelope import decode_envelope, decrypt_field, encrypt_field
from app.db import init_engine
from app.models import Payee


SENSITIVE_COLUMNS = ("bank_account_encrypted", "id_number_encrypted", "phone_encrypted")


def _rotate_row(payee, settings, target_version):
    for col in SENSITIVE_COLUMNS:
        token = getattr(payee, col)
        if token is None:
            continue
        kind = decode_envelope(token).get("kind", "generic")
        plaintext = decrypt_field(token, settings)
        setattr(payee, col, encrypt_field(plaintext, settings, kind=kind))
    payee.key_version = target_version


def rotate(
    session_factory,
    settings,
    target_version,
    *,
    batch_size=100,
    fail_after=None,
    on_progress=None,
):
    """Rotate all rows to target_version. Returns (processed, remaining)."""
    if target_version not in settings.master_keys:
        raise SystemExit("target version %d is not present in REF_MASTER_KEYS" % target_version)

    processed = 0
    last_id = None
    while True:
        with session_factory() as db:
            stmt = (
                select(Payee)
                .where(Payee.key_version != target_version, Payee.deleted_at.is_(None))
                .order_by(Payee.id)
                .limit(batch_size)
            )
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
            select(func.count()).select_from(Payee).where(
                Payee.key_version != target_version, Payee.deleted_at.is_(None)
            )
        ).scalar_one()
    return processed, remaining


def main(argv=None):
    parser = argparse.ArgumentParser(description="Rotate payee envelope-encryption KEKs")
    parser.add_argument("--target-version", type=int, required=True)
    parser.add_argument("--batch", type=int, default=100)
    parser.add_argument("--fail-after", type=int, default=None,
                        help="test hook: abort after N rows before the next commit")
    args = parser.parse_args(argv)
    settings = load_settings()
    engine = init_engine()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    processed, remaining = rotate(factory, settings, args.target_version, batch_size=args.batch,
                                  fail_after=args.fail_after)
    print("rotated_rows=%d remaining_old_version=%d target_version=%d" % (processed, remaining, args.target_version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
