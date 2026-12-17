# server/schemas/normalized_event.py
from datetime import datetime
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class NormalizedSecurityEvent(BaseModel):
    """Unified schema across Windows Security, Sysmon, Defender, and PowerShell."""

    # Event Telemetry Core
    event_id: int
    channel: str
    provider: Optional[str] = None
    record_id: Optional[int] = None
    timestamp: datetime
    computer: str
    event_category: str = Field(
        default="unknown",
        description="authentication, execution, persistence, network, defense_evasion, etc."
    )

    # Identity & Access
    user_name: Optional[str] = None
    target_user_name: Optional[str] = None
    user_domain: Optional[str] = None
    logon_type: Optional[int] = None
    auth_package: Optional[str] = None

    # Process & Execution
    process_name: Optional[str] = None
    process_path: Optional[str] = None
    process_id: Optional[int] = None
    parent_process_name: Optional[str] = None
    parent_process_id: Optional[int] = None
    command_line: Optional[str] = None

    # Network
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

    # File & Persistence
    file_path: Optional[str] = None
    file_hash: Optional[str] = None
    registry_key: Optional[str] = None
    registry_value: Optional[str] = None
    service_name: Optional[str] = None

    # Antivirus / Scripting Content
    threat_name: Optional[str] = None
    threat_severity: Optional[str] = None
    script_text: Optional[str] = None

    # Preserved raw metadata
    raw_payload: Dict[str, Any] = Field(default_factory=dict)