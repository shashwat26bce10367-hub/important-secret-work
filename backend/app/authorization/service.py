import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from app.identity.service import ensure_utc
from app.models.agent import Agent
from app.models.permission import Delegation, Permission
from app.models.resource import Resource
from app.schemas.agent import DelegationCreateRequest, PermissionCreate

logger = logging.getLogger("trustfabric.authorization")


class AuthorizationService:
    @staticmethod
    def list_permissions(db: Session, agent_id: str) -> List[Permission]:
        return (
            db.query(Permission)
            .filter(Permission.agent_id == agent_id)
            .order_by(Permission.granted_at.desc())
            .all()
        )

    @staticmethod
    def grant_permission(
        db: Session,
        agent_id: str,
        payload: PermissionCreate,
        granted_by: str = "administrator",
    ) -> Permission:
        expires_at = (
            datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
            if payload.expires_in_days
            else None
        )
        perm = Permission(
            id=f"PRM-{uuid.uuid4().hex[:8].upper()}",
            agent_id=agent_id,
            permission_code=payload.permission_code.strip(),
            resource_target=payload.resource_target.strip().upper(),
            action=payload.action.strip().lower(),
            status="ACTIVE",
            delegable=payload.delegable,
            granted_by=granted_by,
            expires_at=expires_at,
        )
        db.add(perm)
        db.flush()
        logger.info(
            "Granted permission id=%s code=%s resource=%s action=%s to agent=%s",
            perm.id,
            perm.permission_code,
            perm.resource_target,
            perm.action,
            agent_id,
        )
        return perm

    @staticmethod
    def revoke_permission(db: Session, agent_id: str, permission_id: str) -> Optional[Permission]:
        perm = (
            db.query(Permission)
            .filter(Permission.id == permission_id, Permission.agent_id == agent_id)
            .first()
        )
        if not perm:
            return None
        now = datetime.now(timezone.utc)
        perm.status = "REVOKED"
        perm.revoked_at = now

        # Cascade-revoke any child delegated permissions referencing this parent permission
        children = (
            db.query(Permission)
            .filter(
                Permission.parent_permission_id == perm.id,
                Permission.status == "ACTIVE",
            )
            .all()
        )
        for child in children:
            child.status = "REVOKED"
            child.revoked_at = now

        db.flush()
        logger.info(
            "Revoked permission id=%s agent=%s (cascade_revoked=%d)",
            permission_id,
            agent_id,
            len(children),
        )
        return perm

    @classmethod
    def delegate_permissions(
        cls,
        db: Session,
        parent_agent: Agent,
        child_agent: Agent,
        payload: DelegationCreateRequest,
        granted_by: str = "administrator",
    ) -> Tuple[Delegation, List[Permission]]:
        if parent_agent.status != "ACTIVE":
            raise ValueError("Inactive parent agent cannot delegate permissions.")
        if child_agent.status != "ACTIVE":
            raise ValueError("Cannot delegate permissions to an inactive child agent.")
        if parent_agent.id == child_agent.id:
            raise ValueError("An agent cannot delegate permissions to itself.")

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=payload.expires_in_hours)

        parent_perms: List[Permission] = []
        for pid in payload.permission_ids:
            perm = (
                db.query(Permission)
                .filter(Permission.id == pid, Permission.agent_id == parent_agent.id)
                .first()
            )
            if not perm:
                raise ValueError(
                    f"Delegation denied: parent agent '{parent_agent.id}' does not hold permission '{pid}'."
                )
            if perm.status != "ACTIVE" or perm.revoked_at is not None:
                raise ValueError(f"Delegation denied: parent permission '{pid}' is not active.")
            if perm.expires_at is not None and ensure_utc(perm.expires_at) <= now:
                raise ValueError(f"Delegation denied: parent permission '{pid}' has expired.")
            if not perm.delegable:
                raise ValueError(
                    f"Delegation denied: permission '{perm.permission_code}' is not marked delegable."
                )
            # Enforce delegated expiry cannot exceed parent's own expiry
            if perm.expires_at is not None and ensure_utc(perm.expires_at) < expires_at:
                expires_at = ensure_utc(perm.expires_at)
            parent_perms.append(perm)

        delegation = Delegation(
            id=f"DLG-{uuid.uuid4().hex[:8].upper()}",
            parent_agent_id=parent_agent.id,
            child_agent_id=child_agent.id,
            scope=payload.scope,
            is_active=True,
            granted_by=granted_by,
            expires_at=expires_at,
        )
        db.add(delegation)
        db.flush()

        child_perms: List[Permission] = []
        for p_perm in parent_perms:
            child_perm = Permission(
                id=f"PRM-{uuid.uuid4().hex[:8].upper()}",
                agent_id=child_agent.id,
                permission_code=p_perm.permission_code,
                resource_target=p_perm.resource_target,
                action=p_perm.action,
                status="ACTIVE",
                delegable=False,  # Prevent transitive unbounded privilege amplification
                delegation_id=delegation.id,
                parent_permission_id=p_perm.id,
                granted_by=f"delegation:{parent_agent.id}",
                expires_at=expires_at,
            )
            db.add(child_perm)
            child_perms.append(child_perm)

        child_agent.delegator = f"Delegate: {parent_agent.name} ({parent_agent.id})"
        child_agent.delegation_depth = parent_agent.delegation_depth + 1
        db.flush()
        return delegation, child_perms

    @staticmethod
    def list_delegations(db: Session, agent_id: str) -> List[Delegation]:
        return (
            db.query(Delegation)
            .filter(
                (Delegation.parent_agent_id == agent_id)
                | (Delegation.child_agent_id == agent_id)
            )
            .order_by(Delegation.created_at.desc())
            .all()
        )

    @classmethod
    def check_permission(
        cls,
        db: Session,
        agent: Agent,
        resource: Resource,
        action: str,
    ) -> Tuple[bool, Optional[Permission], str]:
        """
        Verify that `agent` holds an active, non-expired permission for `(resource, action)`.
        If the permission was delegated, also verify the delegation record and parent permission
        remain active and non-expired.
        """
        now = datetime.now(timezone.utc)
        action_norm = action.strip().lower()
        res_code = resource.code.strip().upper()
        res_class = resource.classification.strip().upper()

        perms = (
            db.query(Permission)
            .filter(Permission.agent_id == agent.id, Permission.status == "ACTIVE")
            .all()
        )

        for perm in perms:
            if perm.revoked_at is not None:
                continue
            if perm.expires_at is not None and ensure_utc(perm.expires_at) <= now:
                continue

            target_match = (
                perm.resource_target == res_code
                or perm.resource_target == f"CLASS:{res_class}"
                or perm.resource_target == "*"
            )
            action_match = perm.action == action_norm or perm.action == "*"

            if not (target_match and action_match):
                continue

            # If this is a delegated permission, verify parent & delegation integrity
            if perm.delegation_id or perm.parent_permission_id:
                if perm.delegation_id:
                    dlg = (
                        db.query(Delegation)
                        .filter(Delegation.id == perm.delegation_id)
                        .first()
                    )
                    if (
                        not dlg
                        or not dlg.is_active
                        or dlg.revoked_at is not None
                        or ensure_utc(dlg.expires_at) <= now
                    ):
                        continue
                if perm.parent_permission_id:
                    parent_perm = (
                        db.query(Permission)
                        .filter(Permission.id == perm.parent_permission_id)
                        .first()
                    )
                    if (
                        not parent_perm
                        or parent_perm.status != "ACTIVE"
                        or parent_perm.revoked_at is not None
                        or (
                            parent_perm.expires_at is not None
                            and ensure_utc(parent_perm.expires_at) <= now
                        )
                    ):
                        continue

            return True, perm, f"Permission '{perm.permission_code}' verified."

        expected_hint = cls._expected_permission_hint(resource.code, action_norm)
        return False, None, f"Missing permission: {expected_hint}"

    @staticmethod
    def _expected_permission_hint(resource_code: str, action: str) -> str:
        code = resource_code.upper()
        if "FINANCIAL" in code:
            return f"financial.{action}"
        if "EMPLOYEE" in code or "HR" in code:
            return f"employee.{action}"
        if "TICKET" in code:
            return f"tickets.{action}"
        if "PUBLIC" in code or "REPORT" in code:
            return f"reports.{action}"
        if "OPERATIONS" in code:
            return f"operations.{action}"
        return f"{code.lower()}.{action}"
