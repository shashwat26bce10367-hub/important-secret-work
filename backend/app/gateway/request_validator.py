from sqlalchemy.orm import Session

from app.models.access_request import AccessRequest
from app.schemas.gateway import GatewayEvaluateRequest


class DuplicateRequestError(Exception):
    pass


class RequestValidator:
    @staticmethod
    def ensure_unique_request_id(db: Session, payload: GatewayEvaluateRequest) -> None:
        existing = (
            db.query(AccessRequest)
            .filter(AccessRequest.request_id == payload.request_id)
            .first()
        )
        if existing:
            raise DuplicateRequestError(
                f"Duplicate request_id '{payload.request_id}' rejected to prevent replay execution."
            )
