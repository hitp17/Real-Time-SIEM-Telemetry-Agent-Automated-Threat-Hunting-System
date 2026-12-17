from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, Table, ForeignKey
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship
try:
    from server.database.base import Base
except ImportError:
    from server.database.models.agent import Base

incident_alerts = Table(
    "incident_alerts",
    Base.metadata,
    Column("incident_id", Integer, ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", Integer, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
)

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    host = Column(String(128), nullable=False, index=True)
    status = Column(String(32), default="OPEN", index=True)  # OPEN, INVESTIGATING, CONTAINED, CLOSED
    severity = Column(String(32), default="medium")
    risk_score = Column(Integer, default=50)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
    attack_path = Column(JSONB, default=list)
    summary = Column(Text, nullable=True)

    alerts = relationship("Alert", secondary=incident_alerts, backref="incidents")