import logging
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.audit.service import AuditService
from app.datashadow.service import DataShadowService
from app.models.agent import Agent
from app.models.credential import Credential
from app.models.permission import Permission
from app.models.policy import Policy
from app.models.resource import Resource
from app.security.credentials import generate_agent_secret
from app.security.hashing import sha256_hex

logger = logging.getLogger("trustfabric.seed")

# Ephemeral process-local demo credential cache used ONLY by the sandbox
# simulation endpoint (/api/v1/gateway/simulate) so raw secrets are never
# embedded in frontend source code or returned in agent listing APIs.
DEMO_SANDBOX_SECRETS: dict[str, str] = {}


def seed_demo_data(db: Session) -> None:
    if db.query(Agent).count() > 0:
        # Ensure sandbox credentials exist for demo agents during this process if needed
        _ensure_demo_sandbox_credentials(db)
        return

    logger.info("Seeding initial TRUSTFABRIC demonstration dataset...")

    demo_agents = [
        Agent(
            id="AGT-RES-001",
            name="Research Agent",
            agent_type="Autonomous Synthesis",
            role="Research",
            description="Autonomous market & technical synthesis agent with least-privilege public/internal read scopes.",
            status="ACTIVE",
            model_name="Tf-Reasoning-4.2",
            did=f"did:tf:ed25519:{sha256_hex('AGT-RES-001')[:16]}",
            delegator="Principal: Strategy-Root",
            delegation_depth=1,
            trust_score=84,
            anomaly_drift=0.14,
            is_demo_seeded=True,
        ),
        Agent(
            id="AGT-FIN-001",
            name="Finance Agent",
            agent_type="Treasury Reconciler",
            role="Finance",
            description="Financial ledger & treasury reconciliation agent authorized for scoped financial reads.",
            status="ACTIVE",
            model_name="Tf-Deterministic-3.9",
            did=f"did:tf:ed25519:{sha256_hex('AGT-FIN-001')[:16]}",
            delegator="Principal: VP-Finance-HSM",
            delegation_depth=1,
            trust_score=96,
            anomaly_drift=0.03,
            is_demo_seeded=True,
        ),
        Agent(
            id="AGT-HR-001",
            name="HR Agent",
            agent_type="People Operations",
            role="HR",
            description="Authorized HR operations agent permitted to inspect employee records under confidential policy.",
            status="ACTIVE",
            model_name="Tf-Compliance-4.0",
            did=f"did:tf:ed25519:{sha256_hex('AGT-HR-001')[:16]}",
            delegator="Principal: Chief-People-HSM",
            delegation_depth=1,
            trust_score=94,
            anomaly_drift=0.04,
            is_demo_seeded=True,
        ),
        Agent(
            id="AGT-SUP-001",
            name="Customer Support Agent",
            agent_type="Triage & Escalation",
            role="Customer Support",
            description="Customer escalation solver restricted strictly to customer tickets and public knowledge.",
            status="ACTIVE",
            model_name="Tf-Conversational-4.1",
            did=f"did:tf:ed25519:{sha256_hex('AGT-SUP-001')[:16]}",
            delegator="Principal: Support-Ops-Lead",
            delegation_depth=2,
            trust_score=76,
            anomaly_drift=0.22,
            is_demo_seeded=True,
        ),
        Agent(
            id="AGT-OPS-001",
            name="Operations Agent",
            agent_type="Infrastructure Orchestrator",
            role="Operations",
            description="Platform operations responder executing internal runbooks and telemetry workflows.",
            status="ACTIVE",
            model_name="Tf-Ops-4.2",
            did=f"did:tf:ed25519:{sha256_hex('AGT-OPS-001')[:16]}",
            delegator="Principal: CISO-Root-Key",
            delegation_depth=1,
            trust_score=97,
            anomaly_drift=0.02,
            is_demo_seeded=True,
        ),
    ]
    db.add_all(demo_agents)

    demo_resources = [
        Resource(
            id="res-public-reports",
            code="PUBLIC_REPORTS",
            name="Public Research & Transparency Reports",
            kind="lake",
            classification="PUBLIC",
            owner_team="Communications",
            encryption="TLS 1.3 · Signed Manifest",
            records_count="42,100 docs",
            restrictions="Read-only public artifacts",
        ),
        Resource(
            id="res-internal-docs",
            code="INTERNAL_DOCUMENTS",
            name="Internal Engineering & Ops Wiki",
            kind="api",
            classification="INTERNAL",
            owner_team="Platform Engineering",
            encryption="AES-256-GCM · KMS",
            records_count="185,400 docs",
            restrictions="Requires active internal read permission",
        ),
        Resource(
            id="res-financial-db",
            code="FINANCIAL_DB",
            name="Financial Treasury Database",
            kind="database",
            classification="CONFIDENTIAL",
            owner_team="Finance Core",
            encryption="HSM Envelope KMS + mTLS",
            records_count="2.4M txns",
            restrictions="Strict Finance role + explicit financial permission + approved export destination",
        ),
        Resource(
            id="res-employee-db",
            code="EMPLOYEE_DB",
            name="Employee & Payroll Database",
            kind="database",
            classification="CONFIDENTIAL",
            owner_team="People & Payroll",
            encryption="HSM Envelope KMS + Row Policy",
            records_count="48,200 records",
            restrictions="Strict HR role + explicit employee permission + policy gate",
        ),
        Resource(
            id="res-customer-tickets",
            code="CUSTOMER_TICKETS",
            name="Customer Support Ticket Queue",
            kind="warehouse",
            classification="INTERNAL",
            owner_team="Customer Operations",
            encryption="AES-256-GCM",
            records_count="910K tickets",
            restrictions="Scoped to Support & Operations roles",
        ),
        Resource(
            id="res-operations-queue",
            code="OPERATIONS_QUEUE",
            name="Production Operations Runbook Bus",
            kind="vault",
            classification="INTERNAL",
            owner_team="Platform Security",
            encryption="mTLS + Signed Commands",
            records_count="14,820 jobs",
            restrictions="Operations role required",
        ),
    ]
    db.add_all(demo_resources)

    demo_permissions = [
        Permission(
            id="PRM-SEED-01",
            agent_id="AGT-RES-001",
            permission_code="reports.read",
            resource_target="PUBLIC_REPORTS",
            action="read",
            status="ACTIVE",
            delegable=True,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-02",
            agent_id="AGT-RES-001",
            permission_code="internal.read",
            resource_target="INTERNAL_DOCUMENTS",
            action="read",
            status="ACTIVE",
            delegable=False,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-03",
            agent_id="AGT-FIN-001",
            permission_code="financial.read",
            resource_target="FINANCIAL_DB",
            action="read",
            status="ACTIVE",
            delegable=True,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-04",
            agent_id="AGT-FIN-001",
            permission_code="data.export",
            resource_target="FINANCIAL_DB",
            action="export",
            status="ACTIVE",
            delegable=False,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-05",
            agent_id="AGT-FIN-001",
            permission_code="reports.read",
            resource_target="PUBLIC_REPORTS",
            action="read",
            status="ACTIVE",
            delegable=False,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-06",
            agent_id="AGT-HR-001",
            permission_code="employee.read",
            resource_target="EMPLOYEE_DB",
            action="read",
            status="ACTIVE",
            delegable=True,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-07",
            agent_id="AGT-HR-001",
            permission_code="employee.update",
            resource_target="EMPLOYEE_DB",
            action="update",
            status="ACTIVE",
            delegable=False,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-08",
            agent_id="AGT-SUP-001",
            permission_code="tickets.read",
            resource_target="CUSTOMER_TICKETS",
            action="read",
            status="ACTIVE",
            delegable=False,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-09",
            agent_id="AGT-SUP-001",
            permission_code="tickets.update",
            resource_target="CUSTOMER_TICKETS",
            action="update",
            status="ACTIVE",
            delegable=False,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-10",
            agent_id="AGT-OPS-001",
            permission_code="operations.read",
            resource_target="INTERNAL_DOCUMENTS",
            action="read",
            status="ACTIVE",
            delegable=True,
            granted_by="system-seed",
        ),
        Permission(
            id="PRM-SEED-11",
            agent_id="AGT-OPS-001",
            permission_code="operations.execute",
            resource_target="OPERATIONS_QUEUE",
            action="write",
            status="ACTIVE",
            delegable=False,
            granted_by="system-seed",
        ),
    ]
    db.add_all(demo_permissions)

    demo_policies = [
        Policy(
            id="POL-001",
            name="Scoped Financial Treasury Read",
            description="Allow Finance agents to read FINANCIAL_DB when financial.read is active.",
            enabled=True,
            priority=10,
            subject_role="Finance",
            action_scope="read",
            resource_classification="CONFIDENTIAL",
            resource_code="FINANCIAL_DB",
            require_approved_destination=False,
            condition_expression="role == 'Finance' and permission == 'financial.read'",
            effect="ALLOW",
            hit_count_24h=42,
        ),
        Policy(
            id="POL-002",
            name="Approved Financial Export Gate",
            description="Permit Finance export of FINANCIAL_DB strictly to approved internal destinations.",
            enabled=True,
            priority=5,
            subject_role="Finance",
            action_scope="export",
            resource_classification="CONFIDENTIAL",
            resource_code="FINANCIAL_DB",
            require_approved_destination=True,
            condition_expression="destination in APPROVED_DESTINATIONS",
            effect="ALLOW",
            hit_count_24h=7,
        ),
        Policy(
            id="POL-003",
            name="Confidential HR Employee Access Policy",
            description="Allow HR agents with explicit employee.read or employee.update permission to access EMPLOYEE_DB.",
            enabled=True,
            priority=10,
            subject_role="HR",
            action_scope="read,update",
            resource_classification="CONFIDENTIAL",
            resource_code="EMPLOYEE_DB",
            require_approved_destination=False,
            condition_expression="role == 'HR' and permission in ('employee.read','employee.update')",
            effect="ALLOW",
            hit_count_24h=19,
        ),
        Policy(
            id="POL-004",
            name="Zero-Trust Non-HR Payroll Isolation",
            description="Explicitly deny non-HR roles from touching EMPLOYEE_DB.",
            enabled=True,
            priority=2,
            subject_role="Customer Support",
            action_scope="*",
            resource_classification="CONFIDENTIAL",
            resource_code="EMPLOYEE_DB",
            require_approved_destination=False,
            condition_expression="role != 'HR'",
            effect="DENY",
            hit_count_24h=5,
        ),
        Policy(
            id="POL-005",
            name="Public & Internal Baseline Read",
            description="Permit read operations on PUBLIC and INTERNAL resources for permitted agents.",
            enabled=True,
            priority=20,
            subject_role="ANY",
            action_scope="read",
            resource_classification="PUBLIC",
            resource_code="*",
            require_approved_destination=False,
            condition_expression="classification == 'PUBLIC'",
            effect="ALLOW",
            hit_count_24h=128,
        ),
    ]
    db.add_all(demo_policies)
    db.flush()

    _ensure_demo_sandbox_credentials(db)

    # Seed initial DataShadow event and Audit trail baseline
    DataShadowService.record_data_event(
        db,
        request_id="REQ-INIT-001",
        agent_id="AGT-FIN-001",
        agent_name="Finance Agent",
        source_resource="FINANCIAL_DB",
        destination=None,
        action="read",
        classification="CONFIDENTIAL",
        policy_result="POL-001",
        decision="ALLOW",
        risk_signal=None,
    )
    AuditService.record_audit_event(
        db,
        request_id="REQ-INIT-001",
        event_type="Gateway ALLOW: read -> FINANCIAL_DB",
        agent_id="AGT-FIN-001",
        agent_name="Finance Agent",
        resource_name="Financial Treasury Database",
        decision="ALLOW",
        severity="INFO",
        policy_id="POL-001",
        summary="Seeded demonstration baseline: Finance Agent verified for FINANCIAL_DB read.",
        payload={"seeded": True, "classification": "CONFIDENTIAL"},
    )
    db.commit()


def _ensure_demo_sandbox_credentials(db: Session) -> None:
    """
    Create active credentials for seeded demo agents if none exist yet, and keep
    their secrets in process-local memory for the /gateway/simulate sandbox endpoint.
    """
    demo_ids = ["AGT-RES-001", "AGT-FIN-001", "AGT-HR-001", "AGT-SUP-001", "AGT-OPS-001"]
    now = datetime.now(timezone.utc)
    for aid in demo_ids:
        agent = db.query(Agent).filter(Agent.id == aid).first()
        if not agent or agent.status != "ACTIVE":
            continue
        active_cred = (
            db.query(Credential)
            .filter(Credential.agent_id == aid, Credential.is_active.is_(True))
            .first()
        )
        if not active_cred:
            raw_secret, key_prefix, salt, secret_hash = generate_agent_secret(prefix="tf_demo")
            cred = Credential(
                id=f"CRD-SEED-{aid}",
                agent_id=aid,
                key_prefix=key_prefix,
                salt=salt,
                secret_hash=secret_hash,
                is_active=True,
                issued_by="system-seed",
                expires_at=now + timedelta(days=30),
            )
            db.add(cred)
            DEMO_SANDBOX_SECRETS[aid] = raw_secret
        elif aid not in DEMO_SANDBOX_SECRETS:
            # Rotate into fresh process-local demo credential only for simulation sandbox
            raw_secret, key_prefix, salt, secret_hash = generate_agent_secret(prefix="tf_demo")
            active_cred.key_prefix = key_prefix
            active_cred.salt = salt
            active_cred.secret_hash = secret_hash
            DEMO_SANDBOX_SECRETS[aid] = raw_secret
    db.flush()
