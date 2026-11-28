from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, Field

AgentStatusType = Literal["ACTIVE", "INACTIVE", "SUSPENDED", "DEACTIVATED"]
AgentRoleType = Literal[
    "Research",
    "Finance",
    "HR",
    "Customer Support",
    "Operations",
    "Administrator",
]


class AgentCreate(BaseModel):
    id: Optional[str] = Field(default=None, min_length=3, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    agent_type: str = Field(default="Autonomous", min_length=2, max_length=80)
    role: AgentRoleType
    description: str = Field(default="", max_length=500)
    model_name: str = Field(default="Tf-Agentic-4.2", max_length=100)


class AgentUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    role: Optional[AgentRoleType] = None
    description: Optional[str] = Field(default=None, max_length=500)
    status: Optional[AgentStatusType] = None
    trust_score: Optional[int] = Field(default=None, ge=0, le=100)


class CredentialIssueRequest(BaseModel):
    expires_in_days: int = Field(default=30, ge=1, le=365)


class CredentialRevokeRequest(BaseModel):
    reason: str = Field(default="Revoked by administrator", max_length=255)


class CredentialPublicOut(BaseModel):
    id: str
    agent_id: str
    key_prefix: str
    is_active: bool
    issued_by: str
    created_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime] = None
    revocation_reason: Optional[str] = None


class CredentialIssuedResponse(BaseModel):
    credential: CredentialPublicOut
    raw_secret: str
    warning: str = "Store this credential securely. It will never be shown again."


class PermissionCreate(BaseModel):
    permission_code: str = Field(..., min_length=3, max_length=100)
    resource_target: str = Field(..., min_length=2, max_length=100)
    action: Literal["read", "write", "update", "delete", "export"]
    delegable: bool = False
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=365)


class PermissionOut(BaseModel):
    id: str
    agent_id: str
    permission_code: str
    resource_target: str
    action: str
    status: str
    delegable: bool
    delegation_id: Optional[str] = None
    parent_permission_id: Optional[str] = None
    granted_by: str
    granted_at: datetime
    expires_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None


class DelegationCreateRequest(BaseModel):
    child_agent_id: str = Field(..., min_length=3, max_length=64)
    permission_ids: List[str] = Field(..., min_length=1)
    scope: str = Field(..., min_length=3, max_length=255)
    expires_in_hours: int = Field(default=24, ge=1, le=720)


class DelegationOut(BaseModel):
    id: str
    parent_agent_id: str
    child_agent_id: str
    scope: str
    is_active: bool
    granted_by: str
    created_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime] = None


class AgentOut(BaseModel):
    id: str
    name: str
    agent_type: str
    role: str
    description: str
    status: str
    model_name: str
    did: str
    delegator: str
    delegation_depth: int
    trust_score: int
    anomaly_drift: float
    is_demo_seeded: bool
    created_at: datetime
    updated_at: datetime
    last_activity_at: Optional[datetime] = None
    permissions: List[PermissionOut] = Field(default_factory=list)
    active_credentials_count: int = 0
