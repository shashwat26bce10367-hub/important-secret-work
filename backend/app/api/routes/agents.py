from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.authorization.service import AuthorizationService
from app.database import get_db
from app.identity.service import IdentityService
from app.models.credential import Credential
from app.schemas.agent import (
    AgentCreate,
    AgentOut,
    AgentUpdate,
    CredentialIssueRequest,
    CredentialIssuedResponse,
    CredentialPublicOut,
    CredentialRevokeRequest,
    DelegationCreateRequest,
    DelegationOut,
    PermissionCreate,
    PermissionOut,
)
from app.security.admin_auth import require_admin_access

router = APIRouter(prefix="/agents", tags=["DELEGATE ZERO · Agents & Identity"])


def _serialize_agent(db: Session, agent) -> AgentOut:
    perms = AuthorizationService.list_permissions(db, agent.id)
    active_creds = (
        db.query(Credential)
        .filter(Credential.agent_id == agent.id, Credential.is_active.is_(True))
        .count()
    )
    return AgentOut(
        id=agent.id,
        name=agent.name,
        agent_type=agent.agent_type,
        role=agent.role,
        description=agent.description,
        status=agent.status,
        model_name=agent.model_name,
        did=agent.did,
        delegator=agent.delegator,
        delegation_depth=agent.delegation_depth,
        trust_score=agent.trust_score,
        anomaly_drift=agent.anomaly_drift,
        is_demo_seeded=agent.is_demo_seeded,
        created_at=agent.created_at,
        updated_at=agent.updated_at,
        last_activity_at=agent.last_activity_at,
        permissions=[
            PermissionOut(
                id=p.id,
                agent_id=p.agent_id,
                permission_code=p.permission_code,
                resource_target=p.resource_target,
                action=p.action,
                status=p.status,
                delegable=p.delegable,
                delegation_id=p.delegation_id,
                parent_permission_id=p.parent_permission_id,
                granted_by=p.granted_by,
                granted_at=p.granted_at,
                expires_at=p.expires_at,
                revoked_at=p.revoked_at,
            )
            for p in perms
        ],
        active_credentials_count=active_creds,
    )


@router.get("", response_model=List[AgentOut])
def list_agents(db: Session = Depends(get_db)) -> List[AgentOut]:
    agents = IdentityService.list_agents(db)
    return [_serialize_agent(db, a) for a in agents]


@router.post("", response_model=AgentOut, status_code=status.HTTP_201_CREATED)
def register_agent(
    payload: AgentCreate,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> AgentOut:
    try:
        agent = IdentityService.register_agent(db, payload)
        AuditService.record_audit_event(
            db,
            request_id=None,
            event_type="Agent Registered",
            agent_id=agent.id,
            agent_name=agent.name,
            resource_name="DELEGATE_ZERO",
            decision="ALLOW",
            severity="INFO",
            policy_id="DELEGATE-ZERO-REG",
            summary=f"Registered agent '{agent.name}' ({agent.id}) with role {agent.role}.",
            payload={"admin": admin, "role": agent.role},
        )
        db.commit()
        db.refresh(agent)
        return _serialize_agent(db, agent)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("/{agent_id}", response_model=AgentOut)
def get_agent(agent_id: str, db: Session = Depends(get_db)) -> AgentOut:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    return _serialize_agent(db, agent)


@router.patch("/{agent_id}", response_model=AgentOut)
def update_agent(
    agent_id: str,
    payload: AgentUpdate,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> AgentOut:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    updated = IdentityService.update_agent(db, agent, payload)
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Agent Updated",
        agent_id=updated.id,
        agent_name=updated.name,
        resource_name="DELEGATE_ZERO",
        decision="ALLOW",
        severity="INFO",
        policy_id="DELEGATE-ZERO-UPD",
        summary=f"Updated agent '{updated.name}' status={updated.status} role={updated.role}.",
        payload={"admin": admin, "status": updated.status, "role": updated.role},
    )
    db.commit()
    db.refresh(updated)
    return _serialize_agent(db, updated)


@router.delete("/{agent_id}", response_model=AgentOut)
def deactivate_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> AgentOut:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    deactivated = IdentityService.deactivate_agent(db, agent)
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Agent Deactivated (Soft Delete)",
        agent_id=deactivated.id,
        agent_name=deactivated.name,
        resource_name="DELEGATE_ZERO",
        decision="DENY",
        severity="WARNING",
        policy_id="DELEGATE-ZERO-DEL",
        summary=f"Deactivated agent '{deactivated.name}' and revoked all active credentials.",
        payload={"admin": admin},
    )
    db.commit()
    db.refresh(deactivated)
    return _serialize_agent(db, deactivated)


@router.post(
    "/{agent_id}/credentials",
    response_model=CredentialIssuedResponse,
    status_code=status.HTTP_201_CREATED,
)
def issue_agent_credential(
    agent_id: str,
    payload: CredentialIssueRequest,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> CredentialIssuedResponse:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    try:
        cred, raw_secret = IdentityService.issue_credential(
            db, agent, expires_in_days=payload.expires_in_days, issued_by=admin
        )
        AuditService.record_audit_event(
            db,
            request_id=None,
            event_type="Credential Issued",
            agent_id=agent.id,
            agent_name=agent.name,
            resource_name="DELEGATE_ZERO",
            decision="ALLOW",
            severity="INFO",
            policy_id="DELEGATE-ZERO-CRED",
            summary=f"Issued credential {cred.id} (prefix {cred.key_prefix}) for {agent.name}.",
            payload={"credential_id": cred.id, "issued_by": admin},
        )
        db.commit()
        return CredentialIssuedResponse(
            credential=CredentialPublicOut(
                id=cred.id,
                agent_id=cred.agent_id,
                key_prefix=cred.key_prefix,
                is_active=cred.is_active,
                issued_by=cred.issued_by,
                created_at=cred.created_at,
                expires_at=cred.expires_at,
                revoked_at=cred.revoked_at,
                revocation_reason=cred.revocation_reason,
            ),
            raw_secret=raw_secret,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/{agent_id}/credentials", response_model=List[CredentialPublicOut])
def list_agent_credentials(agent_id: str, db: Session = Depends(get_db)) -> List[CredentialPublicOut]:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    creds = IdentityService.list_credentials_metadata(db, agent_id)
    return [
        CredentialPublicOut(
            id=c.id,
            agent_id=c.agent_id,
            key_prefix=c.key_prefix,
            is_active=c.is_active,
            issued_by=c.issued_by,
            created_at=c.created_at,
            expires_at=c.expires_at,
            revoked_at=c.revoked_at,
            revocation_reason=c.revocation_reason,
        )
        for c in creds
    ]


@router.post("/{agent_id}/credentials/{cred_id}/revoke", response_model=CredentialPublicOut)
def revoke_agent_credential(
    agent_id: str,
    cred_id: str,
    payload: CredentialRevokeRequest,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> CredentialPublicOut:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    cred = IdentityService.revoke_credential(db, agent_id, cred_id, reason=payload.reason)
    if not cred:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Credential not found.")
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Credential Revoked",
        agent_id=agent.id,
        agent_name=agent.name,
        resource_name="DELEGATE_ZERO",
        decision="DENY",
        severity="WARNING",
        policy_id="DELEGATE-ZERO-REVOKE",
        summary=f"Revoked credential {cred.id} for {agent.name}: {payload.reason}",
        payload={"credential_id": cred.id, "admin": admin},
    )
    db.commit()
    return CredentialPublicOut(
        id=cred.id,
        agent_id=cred.agent_id,
        key_prefix=cred.key_prefix,
        is_active=cred.is_active,
        issued_by=cred.issued_by,
        created_at=cred.created_at,
        expires_at=cred.expires_at,
        revoked_at=cred.revoked_at,
        revocation_reason=cred.revocation_reason,
    )


@router.post("/{agent_id}/credentials/rotate", response_model=CredentialIssuedResponse)
def rotate_agent_credentials(
    agent_id: str,
    payload: CredentialIssueRequest,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> CredentialIssuedResponse:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    try:
        cred, raw_secret = IdentityService.rotate_credentials(
            db, agent, expires_in_days=payload.expires_in_days, issued_by=admin
        )
        AuditService.record_audit_event(
            db,
            request_id=None,
            event_type="Credential Rotated",
            agent_id=agent.id,
            agent_name=agent.name,
            resource_name="DELEGATE_ZERO",
            decision="ALLOW",
            severity="INFO",
            policy_id="DELEGATE-ZERO-ROTATE",
            summary=f"Rotated credentials for {agent.name}; new prefix {cred.key_prefix}.",
            payload={"credential_id": cred.id, "admin": admin},
        )
        db.commit()
        return CredentialIssuedResponse(
            credential=CredentialPublicOut(
                id=cred.id,
                agent_id=cred.agent_id,
                key_prefix=cred.key_prefix,
                is_active=cred.is_active,
                issued_by=cred.issued_by,
                created_at=cred.created_at,
                expires_at=cred.expires_at,
                revoked_at=cred.revoked_at,
                revocation_reason=cred.revocation_reason,
            ),
            raw_secret=raw_secret,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/{agent_id}/permissions",
    response_model=PermissionOut,
    status_code=status.HTTP_201_CREATED,
)
def assign_permission(
    agent_id: str,
    payload: PermissionCreate,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> PermissionOut:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    perm = AuthorizationService.grant_permission(db, agent_id, payload, granted_by=admin)
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Permission Granted",
        agent_id=agent.id,
        agent_name=agent.name,
        resource_name=perm.resource_target,
        decision="ALLOW",
        severity="INFO",
        policy_id="DELEGATE-ZERO-PERM",
        summary=f"Granted {perm.permission_code} ({perm.action} on {perm.resource_target}) to {agent.name}.",
        payload={"permission_id": perm.id, "granted_by": admin},
    )
    db.commit()
    return PermissionOut(
        id=perm.id,
        agent_id=perm.agent_id,
        permission_code=perm.permission_code,
        resource_target=perm.resource_target,
        action=perm.action,
        status=perm.status,
        delegable=perm.delegable,
        delegation_id=perm.delegation_id,
        parent_permission_id=perm.parent_permission_id,
        granted_by=perm.granted_by,
        granted_at=perm.granted_at,
        expires_at=perm.expires_at,
        revoked_at=perm.revoked_at,
    )


@router.get("/{agent_id}/permissions", response_model=List[PermissionOut])
def get_agent_permissions(agent_id: str, db: Session = Depends(get_db)) -> List[PermissionOut]:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    perms = AuthorizationService.list_permissions(db, agent_id)
    return [
        PermissionOut(
            id=p.id,
            agent_id=p.agent_id,
            permission_code=p.permission_code,
            resource_target=p.resource_target,
            action=p.action,
            status=p.status,
            delegable=p.delegable,
            delegation_id=p.delegation_id,
            parent_permission_id=p.parent_permission_id,
            granted_by=p.granted_by,
            granted_at=p.granted_at,
            expires_at=p.expires_at,
            revoked_at=p.revoked_at,
        )
        for p in perms
    ]


@router.delete("/{agent_id}/permissions/{permission_id}", response_model=PermissionOut)
def revoke_agent_permission(
    agent_id: str,
    permission_id: str,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> PermissionOut:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    perm = AuthorizationService.revoke_permission(db, agent_id, permission_id)
    if not perm:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Permission not found.")
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Permission Revoked",
        agent_id=agent.id,
        agent_name=agent.name,
        resource_name=perm.resource_target,
        decision="DENY",
        severity="WARNING",
        policy_id="DELEGATE-ZERO-PERM-REV",
        summary=f"Revoked {perm.permission_code} ({perm.action} on {perm.resource_target}) from {agent.name}.",
        payload={"permission_id": perm.id, "revoked_by": admin},
    )
    db.commit()
    return PermissionOut(
        id=perm.id,
        agent_id=perm.agent_id,
        permission_code=perm.permission_code,
        resource_target=perm.resource_target,
        action=perm.action,
        status=perm.status,
        delegable=perm.delegable,
        delegation_id=perm.delegation_id,
        parent_permission_id=perm.parent_permission_id,
        granted_by=perm.granted_by,
        granted_at=perm.granted_at,
        expires_at=perm.expires_at,
        revoked_at=perm.revoked_at,
    )


@router.post("/{agent_id}/delegate", response_model=DelegationOut, status_code=status.HTTP_201_CREATED)
def delegate_agent_permissions(
    agent_id: str,
    payload: DelegationCreateRequest,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> DelegationOut:
    parent = IdentityService.get_agent(db, agent_id)
    child = IdentityService.get_agent(db, payload.child_agent_id)
    if not parent or not child:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Parent or child agent not found.",
        )
    try:
        dlg, child_perms = AuthorizationService.delegate_permissions(
            db, parent, child, payload, granted_by=admin
        )
        AuditService.record_audit_event(
            db,
            request_id=None,
            event_type="Bounded Delegation Created",
            agent_id=child.id,
            agent_name=child.name,
            resource_name="DELEGATE_ZERO",
            decision="ALLOW",
            severity="INFO",
            policy_id="DELEGATE-ZERO-DELEGATION",
            summary=f"Delegated {len(child_perms)} bounded permissions from {parent.name} to {child.name}.",
            payload={"delegation_id": dlg.id, "parent_id": parent.id, "scope": dlg.scope},
        )
        db.commit()
        return DelegationOut(
            id=dlg.id,
            parent_agent_id=dlg.parent_agent_id,
            child_agent_id=dlg.child_agent_id,
            scope=dlg.scope,
            is_active=dlg.is_active,
            granted_by=dlg.granted_by,
            created_at=dlg.created_at,
            expires_at=dlg.expires_at,
            revoked_at=dlg.revoked_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


@router.get("/{agent_id}/delegations", response_model=List[DelegationOut])
def list_agent_delegations(agent_id: str, db: Session = Depends(get_db)) -> List[DelegationOut]:
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    rows = AuthorizationService.list_delegations(db, agent_id)
    return [
        DelegationOut(
            id=d.id,
            parent_agent_id=d.parent_agent_id,
            child_agent_id=d.child_agent_id,
            scope=d.scope,
            is_active=d.is_active,
            granted_by=d.granted_by,
            created_at=d.created_at,
            expires_at=d.expires_at,
            revoked_at=d.revoked_at,
        )
        for d in rows
    ]


@router.get("/{agent_id}/activity")
def get_agent_activity(agent_id: str, db: Session = Depends(get_db)):
    agent = IdentityService.get_agent(db, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    reqs = AuditService.list_access_requests(db, limit=50, agent_id=agent_id)
    return [
        {
            "request_id": r.request_id,
            "resource": r.resource_code,
            "action": r.action,
            "purpose": r.purpose,
            "destination": r.destination,
            "decision": r.decision,
            "reason": r.reason,
            "risk_level": r.risk_level,
            "created_at": r.created_at,
        }
        for r in reqs
    ]
