"""AC1: bank account, ID number and phone are stored without any plaintext.

This test inserts known plaintext through the real service, then queries the
database directly (raw SQL, not the ORM) and asserts the plaintext strings have
ZERO hits in the stored ciphertext columns. It also asserts that decrypting
gives back the original value (equivalence).
"""
from __future__ import annotations

import pytest
from sqlalchemy import text

from app.crypto.envelope import decrypt_field
from app.models import Payee
from app.services import payee_service

BANK = "1234567890123456"
IDN = "110101199001011234"
PHONE = "13800138000"


def _seed_one(session_factory, settings, ids):
    with session_factory() as db:
        payee = payee_service.create_payee(
            db, settings,
            org_id=ids["org_id"], site_id=ids["site_id"], name="Fictional Vendor Ltd",
            bank_account=BANK, id_number=IDN, phone=PHONE,
        )
        return payee.id


@pytest.mark.pg_only
def test_ac1_no_plaintext_in_database(session_factory, settings, ids, engine):
    payee_id = _seed_one(session_factory, settings, ids)

    # --- direct database assertions (raw SQL, bypassing the ORM) ---
    with engine.connect() as conn:
        bank_hits = conn.execute(
            text("SELECT count(*) FROM ref_payees WHERE bank_account_encrypted LIKE :p"),
            {"p": "%" + BANK + "%"},
        ).scalar_one()
        idn_hits = conn.execute(
            text("SELECT count(*) FROM ref_payees WHERE id_number_encrypted LIKE :p"),
            {"p": "%" + IDN + "%"},
        ).scalar_one()
        phone_hits = conn.execute(
            text("SELECT count(*) FROM ref_payees WHERE phone_encrypted LIKE :p"),
            {"p": "%" + PHONE + "%"},
        ).scalar_one()
        # The plaintext must not leak into any stored column of the seeded row.
        row = conn.execute(text(
            "SELECT bank_account_encrypted, id_number_encrypted, phone_encrypted, phone_hash, name "
            "FROM ref_payees WHERE id = :id"
        ), {"id": payee_id}).one()

    assert bank_hits == 0, "bank account plaintext found in DB"
    assert idn_hits == 0, "ID number plaintext found in DB"
    assert phone_hits == 0, "phone plaintext found in DB"
    for value in row:
        if value is not None:
            assert BANK not in value
            assert IDN not in value
            assert PHONE not in value

    # --- equivalence: decrypt must return the original values ---
    with session_factory() as db:
        stored = db.get(Payee, payee_id)
        assert decrypt_field(stored.bank_account_encrypted, settings) == BANK
        assert decrypt_field(stored.id_number_encrypted, settings) == IDN
        assert decrypt_field(stored.phone_encrypted, settings) == PHONE


def test_ac1_stored_columns_are_envelope_tokens(session_factory, settings, ids, engine):
    _seed_one(session_factory, settings, ids)
    with engine.connect() as conn:
        raw = conn.execute(text(
            "SELECT bank_account_encrypted FROM ref_payees"
        )).scalar_one()
    assert raw.startswith("refenc1:")
