from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship

try:
    from server.database.base import Base
except ImportError:
    from server.database.models.agent import Base


class SoarActionRecord(Base):
    __tablename__ = "soar_actions"

    id = Column(Integer, primary_key=True, index=True)
    action_type = Column(String(64), nullable=False)   # ISOLATE_HOST, BLOCK_IP, KILL_PROCESS, DISABLE_ACCOUNT, etc.
    target = Column(String(255), nullable=False)       # IP, PID, username, hostname
    host = Column(String(128), nullable=False, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(32), default="SUCCESS")     # SUCCESS, FAILED, DRY_RUN
    execution_mode = Column(String(32), default="SIMULATION") # SIMULATION or LIVE
    result_details = Column(Text, nullable=True)
    executed_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    alert = relationship("Alert", backref="soar_actions")
    