"""AC3: reveal-account access control and audit trail.

Role matrix (parameterised):
  - non-finance role  -> 403 and zero new audit rows
  - finance + reason  -> 200 and exactly one new audit row with matching fields
  - finance no reason -> 422
"""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.api.ref import get_settings
from app.db import get_db
from app.integrations.iam import Principal, get_current_principal
from app.main import app
from app.models import SensitiveAccessLog
from app.services import payee_service

BANK = "1234567890123456"


@pytest.fixture()
def client(session_factory, settings, ids):
    def _get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    principal = Principal(user_id=ids["user_id"], roles=frozenset(), org_id=ids["org_id"])

    def _principal():
        return principal

    app.dependency_overrides[get_db] = _get_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_current_principal] = _principal
    with TestClient(app) as c:
        yield c, principal
    app.dependency_overrides.clear()


def _make_payee(session_factory, settings, ids):
    with session_factory() as db:
        p = payee_service.create_payee(
            db, settings,
            org_id=ids["org_id"], site_id=ids["site_id"], name="Fictional Vendor",
            bank_account=BANK, id_number="110101199001011234", phone="13800138000",
        )
        return p.id


def _audit_count(session_factory):
    with session_factory() as db:
        return db.execute(select(func.count()).select_from(SensitiveAccessLog)).scalar_one()


@pytest.mark.parametrize("roles", [
    frozenset({"admin"}),
    frozenset({"viewer"}),
    frozenset({"finance_readonly"}),
    frozenset(),
])
def test_ac3_non_finance_forbidden_no_audit(client, session_factory, settings, ids, roles):
    c, principal = client
    # mutate principal roles per case
    from app.integrations import iam
    app.dependency_overrides[get_current_principal] = lambda: Principal(
        user_id=ids["user_id"], roles=roles, org_id=ids["org_id"]
    )
    payee_id = _make_payee(session_factory, settings, ids)
    before = _audit_count(session_factory)
    resp = c.post(
        "/api/admin/ref/payees/%s/reveal-account" % payee_id,
        json={"reason": "settlement payment"}
    )
    assert resp.status_code == 403, resp.text
    assert _audit_count(session_factory) == before


def test_ac3_finance_reveal_writes_one_audit(client, session_factory, settings, ids):
    c, _ = client
    app.dependency_overrides[get_current_principal] = lambda: Principal(
        user_id=ids["user_id"], roles=frozenset({"finance"}), org_id=ids["org_id"]
    )
    payee_id = _make_payee(session_factory, settings, ids)
    before = _audit_count(session_factory)
    reason = "monthly settlement payout"
    resp = c.post(
        "/api/admin/ref/payees/%s/reveal-account" % payee_id,
        json={"reason": reason},
        headers={"x-forwarded-for": "203.0.113.9"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["bank_account"] == BANK
    assert _audit_count(session_factory) == before + 1

    with session_factory() as db:
        row = db.execute(select(SensitiveAccessLog).order_by(SensitiveAccessLog.created_at.desc())).scalars().first()
        assert row.viewer_id == ids["user_id"]
        assert row.field == "bank_account"
        assert row.payee_id == payee_id
        assert row.reason == reason
        assert row.ip == "203.0.113.9"


@pytest.mark.parametrize("payload", [{"reason": ""}, {}])
def test_ac3_finance_without_reason_rejected(client, session_factory, settings, ids, payload):
    c, _ = client
    app.dependency_overrides[get_current_principal] = lambda: Principal(
        user_id=ids["user_id"], roles=frozenset({"finance"}), org_id=ids["org_id"]
    )
    payee_id = _make_payee(session_factory, settings, ids)
    before = _audit_count(session_factory)
    resp = c.post("/api/admin/ref/payees/%s/reveal-account" % payee_id, json=payload)
    assert resp.status_code in (400, 422), resp.text
    assert _audit_count(session_factory) == before


def test_ac3_masked_view_hides_full_account(client, session_factory, settings, ids):
    c, _ = client
    app.dependency_overrides[get_current_principal] = lambda: Principal(
        user_id=ids["user_id"], roles=frozenset({"viewer"}), org_id=ids["org_id"]
    )
    payee_id = _make_payee(session_factory, settings, ids)
    resp = c.get("/api/admin/ref/payees/%s" % payee_id)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["bank_account"] == "************3456"
    assert BANK not in resp.text


@pytest.mark.parametrize(
    "reason",
    [
        "x" * 201,                 # one past the 200-character cap
        "settlement\npayout",      # embedded newline (C0 control)
        "settlement\x00payout",    # NUL
        "settlement\x7fpayout",    # DEL
    ],
)
def test_ac3_reason_rejected_when_too_long_or_has_control_chars(
    client, session_factory, settings, ids, reason
):
    c, _ = client
    app.dependency_overrides[get_current_principal] = lambda: Principal(
        user_id=ids["user_id"], roles=frozenset({"finance"}), org_id=ids["org_id"]
    )
    payee_id = _make_payee(session_factory, settings, ids)
    before = _audit_count(session_factory)
    resp = c.post(
        "/api/admin/ref/payees/%s/reveal-account" % payee_id, json={"reason": reason}
    )
    assert resp.status_code == 422, resp.text
    assert _audit_count(session_factory) == before


def test_ac3_reason_trimmed_and_length_cap_boundary(client, session_factory, settings, ids):
    c, _ = client
    app.dependency_overrides[get_current_principal] = lambda: Principal(
        user_id=ids["user_id"], roles=frozenset({"finance"}), org_id=ids["org_id"]
    )
    payee_id = _make_payee(session_factory, settings, ids)

    before = _audit_count(session_factory)
    resp = c.post(
        "/api/admin/ref/payees/%s/reveal-account" % payee_id,
        json={"reason": "   settlement payout   "},
    )
    assert resp.status_code == 200, resp.text
    assert _audit_count(session_factory) == before + 1
    with session_factory() as db:
        rows = db.execute(
            select(SensitiveAccessLog).where(SensitiveAccessLog.reason == "settlement payout")
        ).scalars().all()
        assert len(rows) == 1

    exact = "s" * 200
    before = _audit_count(session_factory)
    resp2 = c.post(
        "/api/admin/ref/payees/%s/reveal-account" % payee_id, json={"reason": exact}
    )
    assert resp2.status_code == 200, resp2.text
    assert _audit_count(session_factory) == before + 1
    with session_factory() as db:
        rows = db.execute(
            select(SensitiveAccessLog).where(SensitiveAccessLog.reason == exact)
        ).scalars().all()
        assert len(rows) == 1
