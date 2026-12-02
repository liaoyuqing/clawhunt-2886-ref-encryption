"""create ref_payees and sensitive_access_logs

Revision ID: 0001_ref_core
Revises:
Create Date: 2026-12-02

"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_ref_core"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ref_payees",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("site_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("bank_account_encrypted", sa.Text(), nullable=True),
        sa.Column("id_number_encrypted", sa.Text(), nullable=True),
        sa.Column("phone_encrypted", sa.Text(), nullable=True),
        sa.Column("phone_hash", sa.String(length=64), nullable=True),
        sa.Column("key_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_ref_payees_org_id", "ref_payees", ["org_id"])
    op.create_index("ix_ref_payees_site_id", "ref_payees", ["site_id"])
    op.create_index("ix_ref_payees_phone_hash", "ref_payees", ["phone_hash"])

    op.create_table(
        "sensitive_access_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("org_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("site_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("viewer_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("field", sa.String(length=64), nullable=False),
        sa.Column("payee_id", sa.Uuid(as_uuid=True), sa.ForeignKey("ref_payees.id"), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_sensitive_access_logs_viewer_id", "sensitive_access_logs", ["viewer_id"])
    op.create_index("ix_sensitive_access_logs_payee_id", "sensitive_access_logs", ["payee_id"])
    op.create_index("ix_sensitive_access_logs_org_id", "sensitive_access_logs", ["org_id"])
    op.create_index("ix_sensitive_access_logs_site_id", "sensitive_access_logs", ["site_id"])


def downgrade() -> None:
    op.drop_table("sensitive_access_logs")
    op.drop_table("ref_payees")
