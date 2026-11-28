import logging
import uuid
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.agent import Agent
from app.models.credential import Credential
from app.schemas.agent import AgentCreate, AgentUpdate
from app.security.credentials import default_expiry, generate_agent_secret, verify_agent_secret
from app.security.hashing import sha256_hex

logger = logging.getLogger("trustfabric.identity")


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class IdentityService:
    @staticmethod
    def list_agents(db: Session) -> List[Agent]:
        return db.query(Agent).order_by(Agent.created_at.asc()).all()

    @staticmethod
    def get_agent(db: Session, agent_id: str) -> Optional[Agent]:
        return db.query(Agent).filter(Agent.id == agent_id).first()

    @staticmethod
    def register_agent(db: Session, payload: AgentCreate) -> Agent:
        agent_id = payload.id or f"AGT-{uuid.uuid4().hex[:6].upper()}"
        existing = db.query(Agent).filter(Agent.id == agent_id).first()
        if existing:
            raise ValueError(f"Agent ID '{agent_id}' already exists.")

        did_suffix = sha256_hex(agent_id)[:16]
        agent = Agent(
            id=agent_id,
            name=payload.name,
            agent_type=payload.agent_type,
            role=payload.role,
            description=payload.description,
            status="ACTIVE",
            model_name=payload.model_name,
            did=f"did:tf:ed25519:{did_suffix}",
            delegator="Principal: Administrator",
            delegation_depth=1,
            trust_score=90,
            anomaly_drift=0.04,
            is_demo_seeded=False,
        )
        db.add(agent)
        db.flush()
        logger.info("Registered new agent id=%s role=%s", agent.id, agent.role)
        return agent

    @staticmethod
    def update_agent(db: Session, agent: Agent, payload: AgentUpdate) -> Agent:
        if payload.name is not None:
            agent.name = payload.name
        if payload.role is not None:
            agent.role = payload.role
        if payload.description is not None:
            agent.description = payload.description
        if payload.status is not None:
            agent.status = payload.status
        if payload.trust_score is not None:
            agent.trust_score = payload.trust_score
        agent.updated_at = datetime.now(timezone.utc)
        db.flush()
        return agent

    @staticmethod
    def deactivate_agent(db: Session, agent: Agent, reason: str = "Deactivated by administrator") -> Agent:
        agent.status = "DEACTIVATED"
        agent.updated_at = datetime.now(timezone.utc)
        # Revoke all active credentials for deactivated agent
        now = datetime.now(timezone.utc)
        active_creds = (
            db.query(Credential)
            .filter(Credential.agent_id == agent.id, Credential.is_active.is_(True))
            .all()
        )
        for cred in active_creds:
            cred.is_active = False
            cred.revoked_at = now
            cred.revocation_reason = reason
        db.flush()
        logger.info("Deactivated agent id=%s and revoked %d credentials", agent.id, len(active_creds))
        return agent

    @staticmethod
    def issue_credential(
        db: Session,
        agent: Agent,
        expires_in_days: int = 30,
        issued_by: str = "administrator",
    ) -> Tuple[Credential, str]:
        if agent.status != "ACTIVE":
            raise ValueError(f"Cannot issue credential for non-active agent '{agent.id}' ({agent.status}).")

        raw_secret, key_prefix, salt, secret_hash = generate_agent_secret()
        cred = Credential(
            id=f"CRD-{uuid.uuid4().hex[:8].upper()}",
            agent_id=agent.id,
            key_prefix=key_prefix,
            salt=salt,
            secret_hash=secret_hash,
            is_active=True,
            issued_by=issued_by,
            expires_at=default_expiry(expires_in_days),
        )
        db.add(cred)
        db.flush()
        logger.info("Issued credential id=%s for agent=%s", cred.id, agent.id)
        return cred, raw_secret

    @staticmethod
    def list_credentials_metadata(db: Session, agent_id: str) -> List[Credential]:
        return (
            db.query(Credential)
            .filter(Credential.agent_id == agent_id)
            .order_by(Credential.created_at.desc())
            .all()
        )

    @staticmethod
    def revoke_credential(
        db: Session, agent_id: str, cred_id: str, reason: str = "Revoked by administrator"
    ) -> Optional[Credential]:
        cred = (
            db.query(Credential)
            .filter(Credential.id == cred_id, Credential.agent_id == agent_id)
            .first()
        )
        if not cred:
            return None
        cred.is_active = False
        cred.revoked_at = datetime.now(timezone.utc)
        cred.revocation_reason = reason
        db.flush()
        logger.info("Revoked credential id=%s agent=%s", cred_id, agent_id)
        return cred

    @classmethod
    def rotate_credentials(
        cls, db: Session, agent: Agent, expires_in_days: int = 30, issued_by: str = "administrator"
    ) -> Tuple[Credential, str]:
        now = datetime.now(timezone.utc)
        old_creds = (
            db.query(Credential)
            .filter(Credential.agent_id == agent.id, Credential.is_active.is_(True))
            .all()
        )
        for cred in old_creds:
            cred.is_active = False
            cred.revoked_at = now
            cred.revocation_reason = "Rotated by administrator"
        return cls.issue_credential(db, agent, expires_in_days=expires_in_days, issued_by=issued_by)

    @staticmethod
    def authenticate_request(
        db: Session,
        claimed_agent_id: str,
        presented_secret: Optional[str],
    ) -> Tuple[bool, Optional[Agent], str]:
        """
        Authenticate an agent using the presented credential secret.
        Establishes identity from the credential and verifies it matches claimed_agent_id
        to prevent impersonation.
        """
        if not presented_secret:
            return False, None, "Missing agent authentication credential."

        prefix = presented_secret[:14]
        candidates = db.query(Credential).filter(Credential.key_prefix == prefix).all()

        matched_cred: Optional[Credential] = None
        for cand in candidates:
            if verify_agent_secret(presented_secret, cand.salt, cand.secret_hash):
                matched_cred = cand
                break

        if not matched_cred:
            return False, None, "Invalid agent credential."

        if not matched_cred.is_active or matched_cred.revoked_at is not None:
            return False, None, "Agent credential has been revoked or deactivated."

        now = datetime.now(timezone.utc)
        if ensure_utc(matched_cred.expires_at) <= now:
            return False, None, "Agent credential has expired."

        authenticated_agent = db.query(Agent).filter(Agent.id == matched_cred.agent_id).first()
        if not authenticated_agent:
            return False, None, "Authenticated agent identity record not found."

        if authenticated_agent.id != claimed_agent_id:
            logger.warning(
                "Identity spoofing attempt: credential owner=%s claimed_agent_id=%s",
                authenticated_agent.id,
                claimed_agent_id,
            )
            return (
                False,
                authenticated_agent,
                f"Identity verification failed: credential belongs to '{authenticated_agent.id}', cannot impersonate '{claimed_agent_id}'.",
            )

        if authenticated_agent.status != "ACTIVE":
            return (
                False,
                authenticated_agent,
                f"Agent '{authenticated_agent.id}' is not active (status={authenticated_agent.status}).",
            )

        authenticated_agent.last_activity_at = now
        db.flush()
        return True, authenticated_agent, "Identity and credential verified."
