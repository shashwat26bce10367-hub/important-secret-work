import json
from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.database import get_db

router = APIRouter(prefix="/audit", tags=["Audit & Evidence"])


@router.get("/records")
def list_audit_records(
    limit: int = 50,
    agent_id: Optional[str] = None,
    db: Session = Depends(get_db),
):
    rows = AuditService.list_audit_records(db, limit=min(limit, 200), agent_id=agent_id)
    return [
        {
            "id": r.id,
            "request_id": r.request_id,
            "event_type": r.event_type,
            "agent_id": r.agent_id,
            "agent_name": r.agent_name,
            "resource_name": r.resource_name,
            "decision": r.decision,
            "severity": r.severity,
            "policy_id": r.policy_id,
            "summary": r.summary,
            "payload": json.loads(r.payload_json or "{}"),
            "sha256_hash": r.sha256_hash,
            "prev_hash": r.prev_hash,
            "created_at": r.created_at,
        }
        for r in rows
    ]
