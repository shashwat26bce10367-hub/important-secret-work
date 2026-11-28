from datetime import datetime
from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field

from app.schemas.gateway import AllowedAction
from app.schemas.resource import ClassificationLevel, ResourceOut


class ClassifyResourceRequest(BaseModel):
    resource_code: str = Field(..., min_length=2, max_length=80)
    classification: ClassificationLevel
    restrictions: Optional[str] = Field(default=None, max_length=500)


class DataShadowEvaluateRequest(BaseModel):
    agent_id: str = Field(..., min_length=2, max_length=64)
    resource: str = Field(..., min_length=2, max_length=80)
    action: AllowedAction
    destination: Optional[str] = Field(default=None, max_length=160)


class DataShadowExportCheckRequest(BaseModel):
    agent_id: str = Field(..., min_length=2, max_length=64)
    resource: str = Field(..., min_length=2, max_length=80)
    destination: str = Field(..., min_length=2, max_length=160)


class DataShadowEvaluateResponse(BaseModel):
    allowed: bool
    classification: str
    reason: str
    policy_id: Optional[str] = None
    risk_signal: Optional[str] = None
    destination_approved: Optional[bool] = None


class DataEventOut(BaseModel):
    id: str
    request_id: str
    agent_id: Optional[str] = None
    agent_name: str
    source_resource: str
    destination: Optional[str] = None
    action: str
    classification: str
    policy_result: str
    decision: str
    risk_signal: Optional[str] = None
    interrupted: bool
    created_at: datetime


class DataShadowResourcesSummary(BaseModel):
    resources: List[ResourceOut]
    distribution: Dict[str, int]
    approved_destinations: List[str]
