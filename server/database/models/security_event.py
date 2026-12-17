from datetime import datetime
from sqlalchemy.sql import func
from sqlalchemy import UniqueConstraint

from sqlalchemy import (
   Boolean,
   BigInteger,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)

from sqlalchemy.orm import relationship

from server.database.base import Base


class SecurityEvent(Base):
    """
    Database model representing a normalized
    security event received from an AI SOC Agent.
    """

    __tablename__ = "security_events"

    # --------------------------------------------------
    # Event Database ID
    # --------------------------------------------------

    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    __table_args__ = (
    UniqueConstraint(
        "agent_id",
        "channel",
        "record_id",
        name="uq_security_event_agent_channel_record",
        ),
    )

    # --------------------------------------------------
    # Agent Identity
    # --------------------------------------------------

    agent_id = Column(
        String(50),
        ForeignKey(
            "agents.agent_id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    # --------------------------------------------------
    # Windows / Event Information
    # --------------------------------------------------

    channel = Column(
        String(100),
        nullable=False,
        index=True,
    )

    event_id = Column(
        Integer,
        nullable=False,
        index=True,
    )

    record_id = Column(
    BigInteger,
    nullable=False,
    index=True,
    )

    event_type = Column(
        String(100),
        nullable=True,
        index=True,
    )

    source = Column(
        String(255),
        nullable=True,
    )

    computer = Column(
        String(255),
        nullable=True,
    )

    # --------------------------------------------------
    # Event Time
    # --------------------------------------------------

    event_timestamp = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    # --------------------------------------------------
    # Event Data
    # --------------------------------------------------

    message_data = Column(
        JSON,
        nullable=True,
    )

    raw_message = Column(
        Text,
        nullable=True,
    )



      # --------------------------------------------------
    # SOC Analysis
    # --------------------------------------------------
    
    severity = Column(
        String(20),
        nullable=False,
        default="info",
        index=True,
    )
    
    is_suspicious = Column(
        Boolean,
        nullable=False,
        default=False,
        index=True,
    )
    
    analysis_reason = Column(
        Text,
        nullable=True,
    )

        # --------------------------------------------------
    # MITRE ATT&CK Mapping
    # --------------------------------------------------

    mitre_tactic = Column(
        String(100),
        nullable=True,
        index=True,
    )

    mitre_technique_id = Column(
        String(50),
        nullable=True,
        index=True,
    )

    mitre_technique_name = Column(
        String(255),
        nullable=True,
    )
    # --------------------------------------------------
    # Server Receive Time
    # --------------------------------------------------

    received_at = Column(
    DateTime(timezone=True),
    server_default=func.now(),
    nullable=False,
    index=True,
    )

    # --------------------------------------------------
    # Relationships
    # --------------------------------------------------

    agent = relationship(
        "Agent",
        back_populates="security_events",
    )

    alerts = relationship(
        "Alert",
        back_populates="security_event",
        cascade="all, delete-orphan",
    )

  