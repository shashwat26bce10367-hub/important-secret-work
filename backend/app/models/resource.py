from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.agent import utcnow


class Resource(Base):
    __tablename__ = "resources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    code: Mapped[str] = mapped_column(String(80), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False, default="database")
    classification: Mapped[str] = mapped_column(
        String(32), nullable=False, default="INTERNAL", index=True
    )
    owner_team: Mapped[str] = mapped_column(String(100), nullable=False, default="Platform Security")
    encryption: Mapped[str] = mapped_column(String(120), nullable=False, default="AES-256-GCM")
    records_count: Mapped[str] = mapped_column(String(64), nullable=False, default="0 records")
    restrictions: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_decoy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=True
    )
