from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    agent_type: Mapped[str] = mapped_column(String(80), nullable=False, default="Autonomous")
    role: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE", index=True)
    model_name: Mapped[str] = mapped_column(String(100), nullable=False, default="Tf-Agentic-4.2")
    did: Mapped[str] = mapped_column(String(160), nullable=False, unique=True)
    delegator: Mapped[str] = mapped_column(String(160), nullable=False, default="Principal: CISO-Root-Key")
    delegation_depth: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    trust_score: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    anomaly_drift: Mapped[float] = mapped_column(Float, nullable=False, default=0.05)
    is_demo_seeded: Mapped[bool] = mapped_column(default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
    last_activity_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
