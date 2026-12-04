"""Admin API for payee management and audited full-account reveal."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, load_settings
from app.crypto.envelope import decrypt_field
from app.db import get_db
from app.integrations.iam import Principal, get_current_principal
from app.models import Payee
from app.services import payee_service

router = APIRouter(prefix="/api/admin/ref", tags=["ref"])


def get_settings() -> Settings:
    return load_settings()


class RevealRequest(BaseModel):
    reason: str = Field(default="", description="Why the full account is being viewed")


REASON_MAX_LEN = 200
# C0 control characters plus DEL: never valid in an audit reason and a common
# way to smuggle newlines or terminal escapes into audit exports.
_CONTROL_CHARS = set(range(0x20)) | {0x7F}


def _clean_reason(raw: str) -> str:
    """Validate and normalise the reveal reason before it is audited.

    Blank -> 422, longer than REASON_MAX_LEN -> 422, C0/DEL control character
    -> 422. Surrounding whitespace is stripped, so the audited value is the
    value the caller meant to record.
    """
    reason = (raw or "").strip()
    if not reason:
        raise HTTPException(status_code=422, detail="reason is required to reveal bank account")
    if len(reason) > REASON_MAX_LEN:
        raise HTTPException(
            status_code=422,
            detail="reason must be at most %d characters" % REASON_MAX_LEN,
        )
    if any(ord(ch) in _CONTROL_CHARS for ch in reason):
        raise HTTPException(status_code=422, detail="reason must not contain control characters")
    return reason


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host
    return None


@router.post("/payees/{payee_id}/reveal-account")
def reveal_bank_account(
    payee_id: uuid.UUID,
    body: RevealRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_current_principal),
):
    """Return the full bank account of a payee. finance-only, always audited.

    Access rules:
    - Only the finance role may reveal a full bank account (others get 403).
    - A non-empty reason is mandatory and must be at most 200 characters with
      no control characters (any violation -> 422).
    - Every successful reveal appends exactly one sensitive_access_logs row.
    """
    if not principal.has_role("finance"):
        raise HTTPException(status_code=403, detail="finance role required to reveal bank account")

    reason = _clean_reason(body.reason)

    payee = db.get(Payee, payee_id)
    if payee is None or payee.deleted_at is not None:
        raise HTTPException(status_code=404, detail="payee not found")

    full_account = decrypt_field(payee.bank_account_encrypted, settings)
    if full_account is None:
        raise HTTPException(status_code=404, detail="payee has no bank account on file")

    payee_service.record_access(
        db,
        settings,
        viewer_id=principal.user_id,
        field="bank_account",
        payee_id=payee.id,
        reason=reason,
        org_id=payee.org_id,
        site_id=payee.site_id,
        ip=_client_ip(request),
    )
    return {"payee_id": str(payee.id), "field": "bank_account", "bank_account": full_account}


@router.get("/payees/{payee_id}")
def get_payee(
    payee_id: uuid.UUID,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_current_principal),
):
    """Return a payee with all sensitive fields masked."""
    payee = db.get(Payee, payee_id)
    if payee is None or payee.deleted_at is not None:
        raise HTTPException(status_code=404, detail="payee not found")
    return payee_service.masked_view(settings, payee)
