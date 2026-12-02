"""AC2: the rotation script can be interrupted and re-run; every record then
decrypts under the new key version, the count is unchanged, and all rows end on
the new version.
"""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select

from app.crypto.envelope import decrypt_field, key_version_of
from app.models import Payee
from app.services import payee_service
from scripts.rotate_ref_keys import rotate

N = 25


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


def test_ac2_interrupt_then_resume(session_factory, settings_v2, ids, settings):
    _seed(session_factory, settings, ids)

    with session_factory() as db:
        total_before = db.execute(select(func.count()).select_from(Payee)).scalar_one()
    assert total_before == N

    # First attempt: simulate a hard interruption after a few rows (before commit).
    with pytest.raises(RuntimeError):
        rotate(session_factory, settings_v2, target_version=2, batch_size=5, fail_after=7)

    # Interruption rolled the in-flight batch back: some rows may still be v2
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
            for col in ("bank_account_encrypted", "id_number_encrypted", "phone_encrypted"):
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
