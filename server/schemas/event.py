from datetime import datetime
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict


# Base class for common event fields
class EventDataBase(BaseModel):
    channel: str
    event_id: int
    record_id: int
    event_type: Optional[str] = None
    source: Optional[str] = None
    computer: Optional[str] = None

    # Allows Dict, List, or string so Windows event strings don't fail validation
    message_data: Optional[Union[Dict[str, Any], List[Any], str]] = None
    raw_message: Optional[str] = None


# Used when an agent submits events
class EventData(EventDataBase):
    timestamp: datetime


# Used when returning security events from PostgreSQL
class SecurityEventResponse(EventDataBase):
    id: int
    agent_id: str
    severity: str
    is_suspicious: bool
    analysis_reason: Optional[str] = None

    # Maps database event_timestamp
    event_timestamp: Optional[datetime] = None
    timestamp: Optional[datetime] = None

    # MITRE ATT&CK Mapping
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None

    category: Optional[str] = None

    received_at: datetime

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


# The exact class name your security_events.py router requires
class SecurityEventListResponse(BaseModel):
    total: int
    events: List[SecurityEventResponse]


# Aliases so other files don't throw import errors
EventListResponse = SecurityEventListResponse
SecurityEventOut = SecurityEventResponse
EventResponse = SecurityEventResponse