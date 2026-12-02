"""Payee service: encrypt-on-write, mask-on-read, audited reveal."""
from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.crypto.envelope import decrypt_field, encrypt_field
from app.crypto.hmac_hash import hmac_phone_hash
from app.crypto.mask import mask_field
from app.models import Payee, SensitiveAccessLog


def create_payee(
    db: Session,
    settings: Settings,
    *,
    org_id: uuid.UUID,
    site_id: uuid.UUID,
    name: str,
    bank_account: str | None,
    id_number: str | None,
    phone: str | None,
    created_by: uuid.UUID | None = None,
) -> Payee:
    """Persist a payee, encrypting each sensitive field with its own envelope."""
    payee = Payee(
        org_id=org_id,
        site_id=site_id,
        name=name,
        created_by=created_by,
        bank_account_encrypted=encrypt_field(bank_account, settings, kind="bank_account"),
        id_number_encrypted=encrypt_field(id_number, settings, kind="id_number"),
        phone_encrypted=encrypt_field(phone, settings, kind="phone"),
        phone_hash=hmac_phone_hash(phone, settings) if phone else None,
    )
    db.add(payee)
    db.commit()
    db.refresh(payee)
    return payee


def masked_view(settings: Settings, payee: Payee) -> dict:
    """Return a masked representation for ordinary API responses."""
    bank = decrypt_field(payee.bank_account_encrypted, settings)
    idn = decrypt_field(payee.id_number_encrypted, settings)
    phone = decrypt_field(payee.phone_encrypted, settings)
    return {
        "id": str(payee.id),
        "name": payee.name,
        "bank_account": mask_field(bank, "bank_account"),
        "id_number": mask_field(idn, "id_number"),
        "phone": mask_field(phone, "phone"),
    }


def find_duplicate_phone(db: Session, settings: Settings, phone: str) -> list[uuid.UUID]:
    """Return payee ids sharing the same phone hash (dedup helper)."""
    wanted = hmac_phone_hash(phone, settings)
    rows = db.execute(select(Payee.id).where(Payee.phone_hash == wanted, Payee.deleted_at.is_(None)))
    return [r[0] for r in rows]


def record_access(
    db: Session,
    settings: Settings,
    *,
    viewer_id: uuid.UUID,
    field: str,
    payee_id: uuid.UUID,
    reason: str,
    org_id: uuid.UUID,
    site_id: uuid.UUID,
    ip: str | None,
) -> SensitiveAccessLog:
    """Append one audit row for a revealed sensitive field."""
    row = SensitiveAccessLog(
        org_id=org_id,
        site_id=site_id,
        viewer_id=viewer_id,
        field=field,
        payee_id=payee_id,
        reason=reason,
        ip=ip,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row
