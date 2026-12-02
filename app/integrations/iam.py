"""S2-IAM interface stub.

The full identity / role / data-scope service is a separate work item (S2-IAM).
For this delivery it is replaced by a small stub that resolves the current
principal from headers and exposes a role check. INTEGRATION POINT: replace
``get_current_principal`` with the real S2-IAM client when it lands. The rest
of the code only depends on the ``Principal`` shape returned here.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from fastapi import Header


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    roles: frozenset[str]
    org_id: uuid.UUID
    site_ids: frozenset[uuid.UUID] = field(default_factory=frozenset)

    def has_role(self, role: str) -> bool:
        return role in self.roles


class UnauthenticatedError(Exception):
    pass


def get_current_principal(
    x_user_id: str | None = Header(default=None),
    x_user_roles: str | None = Header(default=None),
    x_org_id: str | None = Header(default=None),
) -> Principal:
    """Resolve the caller from request headers (S2-IAM stub).

    X-User-Id / X-Org-Id are UUID strings; X-User-Roles is a comma-separated list.
    """
    if not x_user_id or not x_org_id:
        raise UnauthenticatedError("missing identity headers")
    try:
        user_id = uuid.UUID(x_user_id)
        org_id = uuid.UUID(x_org_id)
    except ValueError as exc:
        raise UnauthenticatedError("invalid uuid in identity headers") from exc
    roles = frozenset(r.strip() for r in (x_user_roles or "").split(",") if r.strip())
    return Principal(user_id=user_id, roles=roles, org_id=org_id)
