from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, Field


class PolicyCreate(BaseModel):
    id: Optional[str] = Field(default=None, max_length=64)
    name: str = Field(..., min_length=2, max_length=160)
    description: str = Field(default="", max_length=500)
    enabled: bool = True
    priority: int = Field(default=10, ge=0, le=1000)
    subject_role: str = Field(default="ANY", max_length=80)
    action_scope: str = Field(default="*", max_length=120)
    resource_classification: Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "ANY"] = "ANY"
    resource_code: str = Field(default="*", max_length=80)
    require_approved_destination: bool = False
    condition_expression: str = Field(default="true", max_length=255)
    effect: Literal["ALLOW", "DENY", "QUARANTINE"] = "DENY"


class PolicyUpdate(BaseModel):
    enabled: Optional[bool] = None
    priority: Optional[int] = Field(default=None, ge=0, le=1000)
    effect: Optional[Literal["ALLOW", "DENY", "QUARANTINE"]] = None
    description: Optional[str] = Field(default=None, max_length=500)


class PolicyOut(BaseModel):
    id: str
    name: str
    description: str
    enabled: bool
    priority: int
    subject_role: str
    action_scope: str
    resource_classification: str
    resource_code: str
    require_approved_destination: bool
    condition_expression: str
    effect: str
    hit_count_24h: int
    created_at: datetime
