"""SQLAlchemy 2 ORM models for the reference/identity encryption feature.

All business tables carry the shared columns required by the platform standard:
id (UUID), org_id, site_id, created_at, created_by, updated_at, deleted_at.
Money is stored as integer minor units (fen) elsewhere; here the sensitive
payee fields are stored only as AES-256-GCM envelope tokens (see app/crypto).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, String, Text, Uuid, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class CommonMixin:
    """Shared columns required on every business table."""

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    site_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now())
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow, server_default=func.now())
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Payee(CommonMixin, Base):
    __tablename__ = "ref_payees"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    # Sensitive fields: stored ONLY as encrypted envelope tokens, never plaintext.
    bank_account_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    id_number_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    phone_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Deterministic HMAC-SHA256 of the normalised phone, for duplicate detection.
    phone_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # Row-level key version shared by the sensitive columns (rotation cursor).
    key_version: Mapped[int] = mapped_column(nullable=False, default=1)


class SensitiveAccessLog(CommonMixin, Base):
    __tablename__ = "sensitive_access_logs"

    viewer_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    field: Mapped[str] = mapped_column(String(64), nullable=False)
    payee_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("ref_payees.id"), nullable=False, index=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
