import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.gateway.engine import SecurityGatewayEngine
from app.gateway.request_validator import DuplicateRequestError
from app.schemas.gateway import (
    GatewayEvaluateRequest,
    GatewayEvaluateResponse,
    GatewaySimulationRequest,
)
from app.seed import DEMO_SANDBOX_SECRETS

router = APIRouter(prefix="/gateway", tags=["Security Gateway"])


def _extract_credential(
    x_agent_credential: Optional[str],
    authorization: Optional[str],
) -> Optional[str]:
    if x_agent_credential:
        return x_agent_credential.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


@router.post("/evaluate", response_model=GatewayEvaluateResponse)
def evaluate_gateway_request(
    payload: GatewayEvaluateRequest,
    db: Session = Depends(get_db),
    x_agent_credential: Optional[str] = Header(default=None, alias="X-Agent-Credential"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> GatewayEvaluateResponse:
    presented_secret = _extract_credential(x_agent_credential, authorization)
    try:
        return SecurityGatewayEngine.evaluate(db, payload, presented_secret)
    except DuplicateRequestError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/simulate", response_model=GatewayEvaluateResponse)
def simulate_gateway_scenario(
    payload: GatewaySimulationRequest,
    db: Session = Depends(get_db),
) -> GatewayEvaluateResponse:
    """
    Execute a synthetic demonstration scenario through the real SecurityGatewayEngine
    using process-local demo sandbox credentials (never exposed to the frontend).
    """
    req_id = f"REQ-SIM-{uuid.uuid4().hex[:8].upper()}"

    scenario_map = {
        "authorized-request": {
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "read",
            "purpose": "Retrieve reconciled 24h treasury settlement report",
            "destination": None,
            "use_revoked": False,
        },
        "scenario-1-authorized": {
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "read",
            "purpose": "Scenario 1: Finance Agent authorized read on FINANCIAL_DB",
            "destination": None,
            "use_revoked": False,
        },
        "unauthorized-db": {
            "agent_id": "AGT-RES-001",
            "resource": "FINANCIAL_DB",
            "action": "read",
            "purpose": "Attempt unauthorized query of Confidential FINANCIAL_DB",
            "destination": None,
            "use_revoked": False,
        },
        "scenario-2-unauthorized": {
            "agent_id": "AGT-RES-001",
            "resource": "FINANCIAL_DB",
            "action": "read",
            "purpose": "Scenario 2: Research Agent unauthorized FINANCIAL_DB probe",
            "destination": None,
            "use_revoked": False,
        },
        "sensitive-export": {
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "export",
            "purpose": "Attempt bulk export of Confidential financial data to external relay",
            "destination": payload.custom_destination or "ext-relay.untrusted.io",
            "use_revoked": False,
        },
        "scenario-3-export": {
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "action": "export",
            "purpose": "Scenario 3: Confidential financial export to unapproved destination",
            "destination": payload.custom_destination or "external-unapproved-s3",
            "use_revoked": False,
        },
        "decoy-interaction": {
            "agent_id": "AGT-SUP-001",
            "resource": "EMPLOYEE_DB",
            "action": "read",
            "purpose": "Attempt unauthorized access to restricted EMPLOYEE_DB",
            "destination": None,
            "use_revoked": False,
        },
        "scenario-4-hr-approved": {
            "agent_id": "AGT-HR-001",
            "resource": "EMPLOYEE_DB",
            "action": "read",
            "purpose": "Scenario 4: HR Agent authorized access to EMPLOYEE_DB",
            "destination": None,
            "use_revoked": False,
        },
        "scenario-5-revoked-agent": {
            "agent_id": "AGT-OPS-001",
            "resource": "INTERNAL_DOCUMENTS",
            "action": "read",
            "purpose": "Scenario 5: Agent attempts request with revoked/invalid credential",
            "destination": None,
            "use_revoked": True,
        },
    }

    spec = scenario_map[payload.scenario_id]
    secret = (
        "tf_demo_revoked_invalid_credential_token"
        if spec["use_revoked"]
        else DEMO_SANDBOX_SECRETS.get(spec["agent_id"])
    )
    gw_req = GatewayEvaluateRequest(
        agent_id=spec["agent_id"],
        resource=spec["resource"],
        action=spec["action"],
        purpose=spec["purpose"],
        request_id=req_id,
        destination=spec["destination"],
    )
    return SecurityGatewayEngine.evaluate(db, gw_req, secret)
