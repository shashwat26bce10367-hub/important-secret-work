from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.authorization.service import AuthorizationService
from app.config import get_settings
from app.database import get_db
from app.datashadow.service import DataShadowService
from app.identity.service import IdentityService
from app.schemas.datashadow import (
    ClassifyResourceRequest,
    DataEventOut,
    DataShadowEvaluateRequest,
    DataShadowEvaluateResponse,
    DataShadowExportCheckRequest,
    DataShadowResourcesSummary,
)
from app.schemas.resource import ResourceOut
from app.security.admin_auth import require_admin_access

router = APIRouter(prefix="/datashadow", tags=["DATASHADOW · Data Intelligence"])


def _res_out(r) -> ResourceOut:
    return ResourceOut(
        id=r.id,
        code=r.code,
        name=r.name,
        kind=r.kind,
        classification=r.classification,
        owner_team=r.owner_team,
        encryption=r.encryption,
        records_count=r.records_count,
        restrictions=r.restrictions,
        is_decoy=r.is_decoy,
        is_active=r.is_active,
        created_at=r.created_at,
        updated_at=r.updated_at,
    )


@router.post("/classify", response_model=ResourceOut)
def classify_resource(
    payload: ClassifyResourceRequest,
    db: Session = Depends(get_db),
    admin: str = Depends(require_admin_access),
) -> ResourceOut:
    res = DataShadowService.get_resource_by_code_or_id(db, payload.resource_code)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")
    res.classification = payload.classification
    if payload.restrictions is not None:
        res.restrictions = payload.restrictions
    AuditService.record_audit_event(
        db,
        request_id=None,
        event_type="DataShadow Classification Assigned",
        agent_id="ADMINISTRATOR",
        agent_name=admin,
        resource_name=res.code,
        decision="ALLOW",
        severity="INFO",
        policy_id="DATASHADOW-CLASSIFY",
        summary=f"Classified {res.code} as {res.classification}.",
        payload={"classification": res.classification},
    )
    db.commit()
    db.refresh(res)
    return _res_out(res)


@router.post("/evaluate", response_model=DataShadowEvaluateResponse)
def evaluate_datashadow(
    payload: DataShadowEvaluateRequest,
    db: Session = Depends(get_db),
) -> DataShadowEvaluateResponse:
    agent = IdentityService.get_agent(db, payload.agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    if agent.status != "ACTIVE":
        return DataShadowEvaluateResponse(
            allowed=False,
            classification="UNKNOWN",
            reason=f"Agent '{agent.id}' is not active ({agent.status}).",
            risk_signal="Inactive agent access attempt",
        )
    res = DataShadowService.get_resource_by_code_or_id(db, payload.resource)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")

    perm_ok, _, perm_reason = AuthorizationService.check_permission(db, agent, res, payload.action)
    allowed, pol_id, ds_reason, signal = DataShadowService.evaluate_data_policy(
        db,
        agent=agent,
        resource=res,
        action=payload.action,
        destination=payload.destination,
        permission_granted=perm_ok,
    )
    final_allowed = perm_ok and allowed
    reason = ds_reason if perm_ok else f"{perm_reason}. {ds_reason}"
    return DataShadowEvaluateResponse(
        allowed=final_allowed,
        classification=res.classification,
        reason=reason,
        policy_id=pol_id,
        risk_signal=signal,
        destination_approved=(
            DataShadowService.is_destination_approved(payload.destination)
            if payload.action == "export"
            else None
        ),
    )


@router.post("/export-check", response_model=DataShadowEvaluateResponse)
def export_check(
    payload: DataShadowExportCheckRequest,
    db: Session = Depends(get_db),
) -> DataShadowEvaluateResponse:
    agent = IdentityService.get_agent(db, payload.agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    res = DataShadowService.get_resource_by_code_or_id(db, payload.resource)
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found.")

    perm_ok, _, perm_reason = AuthorizationService.check_permission(db, agent, res, "export")
    dest_ok = DataShadowService.is_destination_approved(payload.destination)
    allowed, pol_id, ds_reason, signal = DataShadowService.evaluate_data_policy(
        db,
        agent=agent,
        resource=res,
        action="export",
        destination=payload.destination,
        permission_granted=perm_ok,
    )
    final_allowed = perm_ok and allowed and dest_ok and agent.status == "ACTIVE"
    return DataShadowEvaluateResponse(
        allowed=final_allowed,
        classification=res.classification,
        reason=ds_reason if perm_ok else perm_reason,
        policy_id=pol_id,
        risk_signal=signal,
        destination_approved=dest_ok,
    )


@router.get("/events", response_model=List[DataEventOut])
def list_datashadow_events(db: Session = Depends(get_db)) -> List[DataEventOut]:
    events = DataShadowService.list_events(db, limit=100)
    return [
        DataEventOut(
            id=e.id,
            request_id=e.request_id,
            agent_id=e.agent_id,
            agent_name=e.agent_name,
            source_resource=e.source_resource,
            destination=e.destination,
            action=e.action,
            classification=e.classification,
            policy_result=e.policy_result,
            decision=e.decision,
            risk_signal=e.risk_signal,
            interrupted=e.interrupted,
            created_at=e.created_at,
        )
        for e in events
    ]


@router.get("/resources", response_model=DataShadowResourcesSummary)
def list_datashadow_resources(db: Session = Depends(get_db)) -> DataShadowResourcesSummary:
    settings = get_settings()
    resources = DataShadowService.list_resources(db)
    dist = DataShadowService.classification_distribution(db)
    return DataShadowResourcesSummary(
        resources=[_res_out(r) for r in resources],
        distribution=dist,
        approved_destinations=settings.approved_destinations_list,
    )
