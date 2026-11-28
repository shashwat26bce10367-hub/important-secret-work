import json
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.access_request import AccessRequest, AuditRecord
from app.security.hashing import compute_audit_hash


class AuditService:
    @staticmethod
    def _latest_hash(db: Session) -> str:
        latest = db.query(AuditRecord).order_by(desc(AuditRecord.created_at)).first()
        return latest.sha256_hash if latest else "0" * 64

    @classmethod
    def record_audit_event(
        cls,
        db: Session,
        *,
        request_id: Optional[str],
        event_type: str,
        agent_id: str,
        agent_name: str,
        resource_name: str,
        decision: str,
        severity: str,
        policy_id: str,
        summary: str,
        payload: Dict[str, Any],
    ) -> AuditRecord:
        prev_hash = cls._latest_hash(db)
        record_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
        payload_with_meta = {
            "id": record_id,
            "request_id": request_id,
            "event_type": event_type,
            "agent_id": agent_id,
            "resource_name": resource_name,
            "decision": decision,
            "policy_id": policy_id,
            "details": payload,
        }
        digest = compute_audit_hash(payload_with_meta, prev_hash)
        record = AuditRecord(
            id=record_id,
            request_id=request_id,
            event_type=event_type,
            agent_id=agent_id,
            agent_name=agent_name,
            resource_name=resource_name,
            decision=decision,
            severity=severity,
            policy_id=policy_id,
            summary=summary,
            payload_json=json.dumps(payload, default=str),
            sha256_hash=digest,
            prev_hash=prev_hash,
        )
        db.add(record)
        return record

    @staticmethod
    def record_access_request(
        db: Session,
        *,
        request_id: str,
        claimed_agent_id: str,
        authenticated_agent_id: Optional[str],
        resource_code: str,
        action: str,
        purpose: str,
        destination: Optional[str],
        decision: str,
        reason: str,
        risk_level: str,
    ) -> AccessRequest:
        row = AccessRequest(
            request_id=request_id,
            claimed_agent_id=claimed_agent_id,
            authenticated_agent_id=authenticated_agent_id,
            resource_code=resource_code,
            action=action,
            purpose=purpose,
            destination=destination,
            decision=decision,
            reason=reason,
            risk_level=risk_level,
        )
        db.add(row)
        return row

    @staticmethod
    def list_audit_records(
        db: Session, limit: int = 100, agent_id: Optional[str] = None
    ) -> List[AuditRecord]:
        q = db.query(AuditRecord)
        if agent_id:
            q = q.filter(AuditRecord.agent_id == agent_id)
        return q.order_by(desc(AuditRecord.created_at)).limit(limit).all()

    @staticmethod
    def list_access_requests(
        db: Session, limit: int = 100, agent_id: Optional[str] = None
    ) -> List[AccessRequest]:
        q = db.query(AccessRequest)
        if agent_id:
            q = q.filter(AccessRequest.claimed_agent_id == agent_id)
        return q.order_by(desc(AccessRequest.created_at)).limit(limit).all()
