from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field

AllowedAction = Literal["read", "write", "update", "delete", "export"]
DecisionType = Literal["ALLOW", "DENY"]
RiskLevelType = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class GatewayEvaluateRequest(BaseModel):
    agent_id: str = Field(..., min_length=2, max_length=64)
    resource: str = Field(..., min_length=2, max_length=80)
    action: AllowedAction
    purpose: str = Field(..., min_length=3, max_length=500)
    request_id: str = Field(..., min_length=3, max_length=80)
    destination: Optional[str] = Field(default=None, max_length=160)
    metadata: Optional[Dict[str, Any]] = Field(default=None)


class GatewaySimulationRequest(BaseModel):
    scenario_id: Literal[
        "authorized-request",
        "unauthorized-db",
        "sensitive-export",
        "decoy-interaction",
        "scenario-1-authorized",
        "scenario-2-unauthorized",
        "scenario-3-export",
        "scenario-4-hr-approved",
        "scenario-5-revoked-agent",
    ]
    custom_destination: Optional[str] = Field(default=None, max_length=160)


class GatewayStepResult(BaseModel):
    phase: str
    label: str
    detail: str
    passed: bool
    duration_ms: int


class GatewayEvaluateResponse(BaseModel):
    request_id: str
    agent_id: str
    resource: str
    action: str
    decision: DecisionType
    reason: str
    risk_level: RiskLevelType
    modules_checked: List[str]
    module_statuses: Dict[str, str]
    policy_triggered: Optional[str] = None
    audit_recorded: bool
    audit_record_id: Optional[str] = None
    audit_sha256: Optional[str] = None
    steps: List[GatewayStepResult] = Field(default_factory=list)
    timestamp: datetime


class HealthResponse(BaseModel):
    application_name: str
    status: str
    database_status: str
    api_version: str
    environment: str
    timestamp: datetime
