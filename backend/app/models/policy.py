from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.agent import utcnow


class Policy(Base):
    __tablename__ = "policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    priority: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    subject_role: Mapped[str] = mapped_column(String(80), nullable=False, default="ANY")
    action_scope: Mapped[str] = mapped_column(String(120), nullable=False, default="*")
    resource_classification: Mapped[str] = mapped_column(
        String(32), nullable=False, default="ANY", index=True
    )
    resource_code: Mapped[str] = mapped_column(String(80), nullable=False, default="*")
    require_approved_destination: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    condition_expression: Mapped[str] = mapped_column(String(255), nullable=False, default="true")
    effect: Mapped[str] = mapped_column(String(32), nullable=False, default="DENY")
    hit_count_24h: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
