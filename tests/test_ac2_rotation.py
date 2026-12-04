"""AC2: the rotation script can be interrupted and re-run; every record then
decrypts under the new key version, the count is unchanged, and all rows end on
the new version.

Three properties are asserted here:
  1. interruption + re-run converges (no row left behind, count unchanged);
  2. soft-deleted rows are rotated too, and the "remaining" statistic counts
     them (otherwise a deleted payee silently keeps an old KEK forever);
  3. the re-encryption is sealed by the TARGET key, not by whatever version is
     active, so a row can never be stamped with the target version while its
     ciphertext still needs the old key.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select, update

from app.config import Settings
from app.crypto.envelope import DecryptionError, decrypt_field, key_version_of
from app.models import Payee
from app.services import payee_service
from scripts.rotate_ref_keys import SENSITIVE_COLUMNS, rotate, verify

N = 25
SOFT_DELETED = 6


def _seed(session_factory, settings, ids):
    with session_factory() as db:
        for i in range(N):
            payee_service.create_payee(
                db, settings,
                org_id=ids["org_id"], site_id=ids["site_id"], name="Vendor %03d" % i,
                bank_account="400000000000%04d" % i,
                id_number="11010119900101%04d" % i,
                phone="1380013%04d" % i,
            )


def _assert_tokens_on(payee, version, settings):
    """Every sensitive column of one row is sealed by version and decryptable."""
    for col in SENSITIVE_COLUMNS:
        token = getattr(payee, col)
        if token is None:
            continue
        assert key_version_of(token) == version, "%s carries a stale key version" % col
        assert decrypt_field(token, settings), "%s failed to decrypt" % col


def test_ac2_interrupt_then_resume(session_factory, settings_v2, ids, settings):
    _seed(session_factory, settings, ids)

    with session_factory() as db:
        total_before = db.execute(select(func.count()).select_from(Payee)).scalar_one()
    assert total_before == N

    # First attempt: simulate a hard interruption after a few rows (before commit).
    with pytest.raises(RuntimeError):
        rotate(session_factory, settings_v2, target_version=2, batch_size=5, fail_after=7)

    # Interruption rolled the in-flight batch back: some rows may already be v2
    # (earlier committed batches), but none should be corrupted.
    with session_factory() as db:
        committed_v2 = db.execute(
            select(func.count()).select_from(Payee).where(Payee.key_version == 2)
        ).scalar_one()
    # At least one committed batch exists (batch_size 5 -> 5 rows), but not all.
    assert 0 < committed_v2 < N

    # Resume to completion.
    processed, remaining = rotate(session_factory, settings_v2, target_version=2, batch_size=5)
    assert remaining == 0

    with session_factory() as db:
        total_after = db.execute(select(func.count()).select_from(Payee)).scalar_one()
        assert total_after == total_before  # count unchanged

        bad = 0
        wrong_version = 0
        for payee in db.execute(select(Payee)).scalars():
            if payee.key_version != 2:
                wrong_version += 1
            for col in SENSITIVE_COLUMNS:
                token = getattr(payee, col)
                if token is None:
                    continue
                if key_version_of(token) != 2:
                    wrong_version += 1
                try:
                    plain = decrypt_field(token, settings_v2)
                    if plain is None:
                        bad += 1
                except Exception:
                    bad += 1
        assert wrong_version == 0, "rows left on old key version"
        assert bad == 0, "records failed to decrypt with the new key"


def test_ac2_idempotent_second_run(session_factory, settings_v2, ids, settings):
    _seed(session_factory, settings, ids)
    rotate(session_factory, settings_v2, target_version=2, batch_size=10)
    # Second run is a no-op: nothing left to rotate.
    processed, remaining = rotate(session_factory, settings_v2, target_version=2, batch_size=10)
    assert processed == 0
    assert remaining == 0


def test_ac2_soft_deleted_rows_are_rotated(session_factory, settings_v2, settings, ids):
    """Soft-deleted payees are still encrypted rows: they must be rotated too.

    Regression for the query that filtered Payee.deleted_at.is_(None): those
    rows were skipped while the "remaining" counter also ignored them, so the
    script reported success with deleted rows still under the old KEK.
    """
    _seed(session_factory, settings, ids)

    with session_factory() as db:
        all_ids = list(db.execute(select(Payee.id).order_by(Payee.id)).scalars())
        assert len(all_ids) == N
        deleted_ids = all_ids[:SOFT_DELETED]
        db.execute(
            update(Payee)
            .where(Payee.id.in_(deleted_ids))
            .values(deleted_at=datetime.now(timezone.utc))
        )
        db.commit()

    with session_factory() as db:
        soft_before = db.execute(
            select(func.count()).select_from(Payee).where(Payee.deleted_at.is_not(None))
        ).scalar_one()
        total_before = db.execute(select(func.count()).select_from(Payee)).scalar_one()
    assert soft_before == SOFT_DELETED
    assert total_before == N

    # Interrupt mid-run, then resume -- exactly the interrupted-rotation scenario.
    with pytest.raises(RuntimeError):
        rotate(session_factory, settings_v2, target_version=2, batch_size=5, fail_after=7)
    processed, remaining = rotate(session_factory, settings_v2, target_version=2, batch_size=5)
    assert remaining == 0, "remaining_old_version must count soft-deleted rows too"
    assert processed > 0

    with session_factory() as db:
        rows = list(db.execute(select(Payee)).scalars())
        assert len(rows) == total_before, "rotation must not change the row count"
        soft_after = [p for p in rows if p.deleted_at is not None]
        assert len(soft_after) == SOFT_DELETED
        for payee in rows:  # every row, deleted or not
            assert payee.key_version == 2
            _assert_tokens_on(payee, 2, settings_v2)
            assert re.fullmatch(r"400000000000\d{4}", decrypt_field(payee.bank_account_encrypted, settings_v2))
            assert re.fullmatch(r"11010119900101\d{4}", decrypt_field(payee.id_number_encrypted, settings_v2))
            assert re.fullmatch(r"1380013\d{4}", decrypt_field(payee.phone_encrypted, settings_v2))

    rows_off, tokens_off = verify(session_factory, 2)
    assert (rows_off, tokens_off) == (0, 0)


def test_ac2_seals_with_target_key_when_active_version_differs(
    session_factory, settings, settings_v1_only, ids
):
    """Rotation must seal with the target KEK even if it is not the active one.

    settings.active_key_version == 1 while we rotate to 2 (the realistic order:
    the sweep runs first, the operator flips REF_ACTIVE_KEY_VERSION afterwards).
    With the previous code the row was stamped key_version=2 while the token was
    still sealed by KEK v1, so it would stop decrypting once v1 was retired.
    Here the token must be opaque to the old key.
    """
    _seed(session_factory, settings, ids)
    assert settings.active_key_version == 1

    # Key material that claims to be v2 but is not the configured v2 KEK: the
    # tokens must be unintelligible to it too (AAD + AEAD bind the ciphertext to
    # the real target key, not merely to a version label).
    impostor_v2 = Settings(
        master_keys={2: os.urandom(32)},
        active_key_version=2,
        phone_hmac_key=settings.phone_hmac_key,
    )

    processed, remaining = rotate(session_factory, settings, target_version=2, batch_size=7)
    assert processed == N
    assert remaining == 0

    with session_factory() as db:
        for payee in db.execute(select(Payee)).scalars():
            assert payee.key_version == 2
            for col in SENSITIVE_COLUMNS:
                token = getattr(payee, col)
                assert key_version_of(token) == 2, "ciphertext still sealed by a non-target key"
                with pytest.raises(DecryptionError):
                    decrypt_field(token, settings_v1_only)
                with pytest.raises(DecryptionError):
                    decrypt_field(token, impostor_v2)
                assert decrypt_field(token, settings), "target key must decrypt the rotated row"

    rows_off, tokens_off = verify(session_factory, 2)
    assert (rows_off, tokens_off) == (0, 0)
