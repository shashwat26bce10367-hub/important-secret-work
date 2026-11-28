from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, Field

ClassificationLevel = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL"]


class ResourceCreate(BaseModel):
    code: str = Field(..., min_length=2, max_length=80)
    name: str = Field(..., min_length=2, max_length=160)
    kind: str = Field(default="database", max_length=40)
    classification: ClassificationLevel
    owner_team: str = Field(default="Platform Security", max_length=100)
    encryption: str = Field(default="AES-256-GCM", max_length=120)
    records_count: str = Field(default="10K records", max_length=64)
    restrictions: str = Field(default="", max_length=500)
    is_decoy: bool = False


class ResourceUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=160)
    classification: Optional[ClassificationLevel] = None
    owner_team: Optional[str] = Field(default=None, max_length=100)
    restrictions: Optional[str] = Field(default=None, max_length=500)
    is_active: Optional[bool] = None


class ResourceOut(BaseModel):
    id: str
    code: str
    name: str
    kind: str
    classification: str
    owner_team: str
    encryption: str
    records_count: str
    restrictions: str
    is_decoy: bool
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None
