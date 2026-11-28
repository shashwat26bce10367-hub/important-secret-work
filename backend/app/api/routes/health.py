from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import check_database_health, get_db
from app.schemas.gateway import HealthResponse
from app.security.admin_auth import issue_admin_session_token
from app.security.hashing import constant_time_equals

router = APIRouter(tags=["System & Auth"])


class AdminSessionRequest(BaseModel):
    admin_key: str = Field(..., min_length=4, max_length=256)


class AdminSessionResponse(BaseModel):
    token: str
    role: str
    expires_in_seconds: int


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    db_status = check_database_health(db)
    return HealthResponse(
        application_name=settings.trustfabric_app_name,
        status="HEALTHY" if db_status == "CONNECTED" else "DEGRADED",
        database_status=db_status,
        api_version=settings.trustfabric_api_version,
        environment=settings.trustfabric_env,
        timestamp=datetime.now(timezone.utc),
    )


@router.post("/auth/admin/session", response_model=AdminSessionResponse)
def create_admin_session(payload: AdminSessionRequest) -> AdminSessionResponse:
    from fastapi import HTTPException, status

    settings = get_settings()
    if not constant_time_equals(payload.admin_key, settings.trustfabric_admin_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrator key.",
        )
    token = issue_admin_session_token(operator_id="trustfabric-admin", ttl_seconds=3600)
    return AdminSessionResponse(token=token, role="Administrator", expires_in_seconds=3600)
