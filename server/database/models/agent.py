from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

try:
    from server.database.base import Base
except ImportError:
    from server.database.session import Base


class Agent(Base):
    """
    Database model representing an endpoint running
    the AI SOC Agent with enrollment & authorization support.
    """
    __tablename__ = "agents"

    # --------------------------------------------------
    # Database Primary Key
    # --------------------------------------------------
    id = Column(
        Integer,
        primary_key=True,
        index=True,
        autoincrement=True
    )

    # --------------------------------------------------
    # Agent Identity & Enrollment Workflow
    # --------------------------------------------------
    agent_id = Column(
        String(64),
        unique=True,
        nullable=False,
        index=True
    )

    machine_guid = Column(
        String(100),
        unique=True,
        nullable=True,
        index=True
    )

    enrollment_token = Column(
        String(64),
        unique=True,
        nullable=True,
        index=True
    )

    approval_status = Column(
        String(32),
        nullable=False,
        default="PENDING"  # PENDING, APPROVED, REJECTED
    )

    approved_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    # --------------------------------------------------
    # Authentication
    # --------------------------------------------------
    api_key = Column(
        String(128),
        nullable=True
    )

    api_key_hash = Column(
        String(256),
        unique=True,
        nullable=True
    )

    # --------------------------------------------------
    # Host Information
    # --------------------------------------------------
    hostname = Column(
        String(255),
        nullable=False
    )

    username = Column(
        String(255),
        nullable=True
    )

    # --------------------------------------------------
    # Operating System
    # --------------------------------------------------
    os_info = Column(
        String(255),
        nullable=True,
        default="Windows"
    )

    os_name = Column(
        String(100),
        nullable=True
    )

    os_version = Column(
        String(255),
        nullable=True
    )

    os_release = Column(
        String(100),
        nullable=True
    )

    architecture = Column(
        String(50),
        nullable=True
    )

    # --------------------------------------------------
    # Network Information
    # --------------------------------------------------
    ip_address = Column(
        String(64),
        nullable=True,
        default="127.0.0.1"
    )

    mac_address = Column(
        String(50),
        nullable=True
    )

    # --------------------------------------------------
    # Hardware Information
    # --------------------------------------------------
    cpu_count = Column(
        Integer,
        nullable=True
    )

    # --------------------------------------------------
    # Agent Software & Ingestion Control
    # --------------------------------------------------
    agent_version = Column(
        String(50),
        nullable=True,
        default="2.5.0-enterprise"
    )

    status = Column(
        String(30),
        nullable=False,
        default="Offline"
    )

    is_active = Column(
        Boolean,
        nullable=False,
        default=True
    )

    is_ingesting = Column(
        Boolean,
        nullable=False,
        default=True
    )

    # --------------------------------------------------
    # Timestamps
    # --------------------------------------------------
    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False
    )

    last_seen = Column(
        DateTime(timezone=True),
        nullable=True
    )

    # Dedicated timestamp updated strictly when actual event logs are ingested
    last_log_time = Column(
        DateTime(timezone=True),
        nullable=True
    )

    # --------------------------------------------------
    # Relationships
    # --------------------------------------------------
    security_events = relationship(
        "SecurityEvent",
        back_populates="agent",
        cascade="all, delete-orphan",
    )

    alerts = relationship(
        "Alert",
        back_populates="agent",
        cascade="all, delete-orphan",
    )