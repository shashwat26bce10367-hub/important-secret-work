import logging
import uuid
from typing import Dict, List, Optional, Tuple

from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.access_request import DataEvent
from app.models.agent import Agent
from app.models.policy import Policy
from app.models.resource import Resource

logger = logging.getLogger("trustfabric.datashadow")


class DataShadowService:
    @staticmethod
    def list_resources(db: Session) -> List[Resource]:
        return db.query(Resource).order_by(Resource.created_at.asc()).all()

    @staticmethod
    def get_resource_by_code_or_id(db: Session, identifier: str) -> Optional[Resource]:
        norm = identifier.strip()
        return (
            db.query(Resource)
            .filter((Resource.code == norm.upper()) | (Resource.id == norm))
            .first()
        )

    @staticmethod
    def classification_distribution(db: Session) -> Dict[str, int]:
        rows = db.query(Resource).filter(Resource.is_active.is_(True)).all()
        dist = {"PUBLIC": 0, "INTERNAL": 0, "CONFIDENTIAL": 0}
        for r in rows:
            cls = r.classification.upper()
            dist[cls] = dist.get(cls, 0) + 1
        return dist

    @staticmethod
    def is_destination_approved(destination: Optional[str]) -> bool:
        if not destination:
            return False
        settings = get_settings()
        return destination.strip().lower() in settings.approved_destinations_list

    @staticmethod
    def _policy_matches(policy: Policy, agent: Agent, resource: Resource, action: str) -> bool:
        if not policy.enabled:
            return False

        role_ok = (
            policy.subject_role.upper() in ("ANY", "*")
            or policy.subject_role.lower() == agent.role.lower()
        )
        if not role_ok:
            return False

        res_code_ok = (
            policy.resource_code in ("*", "ANY")
            or policy.resource_code.upper() == resource.code.upper()
        )
        if not res_code_ok:
            return False

        class_ok = (
            policy.resource_classification.upper() in ("ANY", "*")
            or policy.resource_classification.upper() == resource.classification.upper()
        )
        if not class_ok:
            return False

        actions = [a.strip().lower() for a in policy.action_scope.split(",") if a.strip()]
        action_ok = "*" in actions or action.lower() in actions
        return action_ok

    @classmethod
    def evaluate_data_policy(
        cls,
        db: Session,
        agent: Agent,
        resource: Resource,
        action: str,
        destination: Optional[str] = None,
        permission_granted: bool = True,
    ) -> Tuple[bool, Optional[str], str, Optional[str]]:
        """
        Evaluate DataShadow classification, policy rules, export destination controls,
        and deterministic risk signals.
        Returns (allowed, policy_id, reason, risk_signal).
        """
        classification = resource.classification.upper()
        action_norm = action.lower()

        # Check recent denial count for deterministic risk signal
        recent_denials = (
            db.query(DataEvent)
            .filter(
                DataEvent.agent_id == agent.id,
                DataEvent.source_resource == resource.code,
                DataEvent.decision == "DENY",
            )
            .count()
        )
        repeated_probe_signal = (
            f"Repeated denied access attempts ({recent_denials + 1}) against {resource.code}"
            if recent_denials >= 1
            else None
        )

        # 1. Decoy / Deception check (if resource is marked decoy)
        if resource.is_decoy:
            return (
                False,
                "POL-DECOY",
                f"Access to deception resource '{resource.code}' is prohibited.",
                "Deception resource interaction detected",
            )

        # 2. Export destination control check
        if action_norm == "export":
            if not destination:
                return (
                    False,
                    "POL-EXPORT-DEST",
                    "Export denied: destination must be explicitly specified and approved.",
                    "Export attempted without approved destination",
                )
            if not cls.is_destination_approved(destination):
                return (
                    False,
                    "POL-EXPORT-DEST",
                    f"Export blocked by DataShadow: destination '{destination}' is not on the approved destination list.",
                    f"Unapproved export destination '{destination}' for {classification} resource",
                )

        # 3. Evaluate active database policies ordered by priority (ascending = highest priority)
        policies = (
            db.query(Policy)
            .filter(Policy.enabled.is_(True))
            .order_by(Policy.priority.asc(), Policy.created_at.asc())
            .all()
        )

        matched_allow: Optional[Policy] = None
        for pol in policies:
            if not cls._policy_matches(pol, agent, resource, action_norm):
                continue

            if pol.require_approved_destination and not cls.is_destination_approved(destination):
                pol.hit_count_24h += 1
                return (
                    False,
                    pol.id,
                    f"Blocked by policy {pol.id} ({pol.name}): destination '{destination}' is not approved.",
                    f"Unapproved destination '{destination}' blocked by {pol.id}",
                )

            eff = pol.effect.upper()
            if eff in ("DENY", "QUARANTINE"):
                pol.hit_count_24h += 1
                return (
                    False,
                    pol.id,
                    f"Denied by DataShadow policy {pol.id}: {pol.name}.",
                    repeated_probe_signal or f"Policy {pol.id} violation on {classification} data",
                )

            if eff == "ALLOW" and matched_allow is None:
                matched_allow = pol

        if not permission_granted:
            sig = (
                f"Unauthorized {classification} data access attempt"
                if classification == "CONFIDENTIAL"
                else repeated_probe_signal
            )
            return False, None, "Explicit agent permission required before data policy allowance.", sig

        # 4. Confidential data requires an explicit ALLOW policy in addition to explicit permission
        if classification == "CONFIDENTIAL":
            if not matched_allow:
                return (
                    False,
                    None,
                    f"CONFIDENTIAL resource '{resource.code}' requires an explicit ALLOW policy for role '{agent.role}' and action '{action_norm}'.",
                    repeated_probe_signal or f"No confidential access policy for {agent.role}",
                )
            matched_allow.hit_count_24h += 1
            return (
                True,
                matched_allow.id,
                f"Allowed under {classification} policy {matched_allow.id} ({matched_allow.name}).",
                None,
            )

        # 5. PUBLIC / INTERNAL with verified permission and no DENY policy
        if matched_allow:
            matched_allow.hit_count_24h += 1
            return (
                True,
                matched_allow.id,
                f"Allowed under {classification} policy {matched_allow.id} ({matched_allow.name}).",
                None,
            )

        return (
            True,
            "DATASHADOW-BASELINE",
            f"Permitted {action_norm} on {classification} resource '{resource.code}'.",
            None,
        )

    @staticmethod
    def record_data_event(
        db: Session,
        *,
        request_id: str,
        agent_id: Optional[str],
        agent_name: str,
        source_resource: str,
        destination: Optional[str],
        action: str,
        classification: str,
        policy_result: str,
        decision: str,
        risk_signal: Optional[str],
    ) -> DataEvent:
        evt = DataEvent(
            id=f"DEV-{uuid.uuid4().hex[:10].upper()}",
            request_id=request_id,
            agent_id=agent_id,
            agent_name=agent_name,
            source_resource=source_resource,
            destination=destination,
            action=action,
            classification=classification,
            policy_result=policy_result,
            decision=decision,
            risk_signal=risk_signal,
            interrupted=(decision != "ALLOW"),
        )
        db.add(evt)
        db.flush()
        return evt

    @staticmethod
    def list_events(db: Session, limit: int = 100) -> List[DataEvent]:
        return db.query(DataEvent).order_by(desc(DataEvent.created_at)).limit(limit).all()
