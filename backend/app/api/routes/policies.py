import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.database import get_db
from app.models.policy import Policy
from app.schemas.policy import PolicyCreate, PolicyOut, PolicyUpdate
from app.security.admin_auth import require_admin_access

router = APIRouter(prefix="/policies", tags=["Policy Architect"])


def _to_out(p: Policy) -> PolicyOut:
    return PolicyOut(
        id=p.id,
        name=p.name,
        description=p.description,
        enabled=p.enabled,
        priority=p.priority,
        subject_role=p.subject_role,
        action_scope=p.action_scope,
        resource_classification=p.resource_classification,
        resource_code=p.resource_code,
        require_approved_destination=p.require_approved_destination,
        condition_expression=p.condition_expression,
        effect=p.effect,
        hit_count_24h=p.hit_count_24h,
        created_at=p.created_at,
    )


@router.get("", response_model=List[PolicyOut])
def list_policies(db: Session = Depends(get_db)) -> List[PolicyOut]:
    rows = db.query(Policy).order_by(Policy.priority.asc(), Policy.created_at.asc()).all()
    return [_to_out(p) for p in rows]


@router.post("", response_model=PolicyOut, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreate,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> PolicyOut:
    pid = payload.id or f"POL-{uuid.uuid4().hex[:5].upper()}"
    if db.query(Policy).filter(Policy.id == pid).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Policy ID already exists.")
    pol = Policy(
        id=pid,
        name=payload.name,
        description=payload.description,
        enabled=payload.enabled,
        priority=payload.priority,
        subject_role=payload.subject_role,
        action_scope=payload.action_scope,
        resource_classification=payload.resource_classification,
        resource_code=payload.resource_code,
        require_approved_destination=payload.require_approved_destination,
        condition_expression=payload.condition_expression,
        effect=payload.effect,
        hit_count_24h=0,
    )
    db.add(pol)
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Policy Created",
        agent_id="ADMINISTRATOR",
        agent_name=admin,
        resource_name=pol.resource_code,
        decision="ALLOW",
        severity="INFO",
        policy_id=pol.id,
        summary=f"Created policy {pol.id} ({pol.name}) effect={pol.effect}.",
        payload={"effect": pol.effect, "classification": pol.resource_classification},
    )
    db.commit()
    db.refresh(pol)
    return _to_out(pol)


@router.patch("/{policy_id}", response_model=PolicyOut)
def update_policy(
    policy_id: str,
    payload: PolicyUpdate,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> PolicyOut:
    pol = db.query(Policy).filter(Policy.id == policy_id).first()
    if not pol:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    if payload.enabled is not None:
        pol.enabled = payload.enabled
    if payload.priority is not None:
        pol.priority = payload.priority
    if payload.effect is not None:
        pol.effect = payload.effect
    if payload.description is not None:
        pol.description = payload.description
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="Policy Updated",
        agent_id="ADMINISTRATOR",
        agent_name=admin,
        resource_name=pol.resource_code,
        decision="ALLOW",
        severity="INFO",
        policy_id=pol.id,
        summary=f"Updated policy {pol.id} enabled={pol.enabled} effect={pol.effect}.",
        payload={"enabled": pol.enabled},
    )
    db.commit()
    db.refresh(pol)
    return _to_out(pol)
