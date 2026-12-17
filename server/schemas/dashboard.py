from pydantic import BaseModel
from datetime import datetime

class DashboardStatsResponse(BaseModel):
    total_alerts: int

    open_alerts: int
    investigating_alerts: int
    resolved_alerts: int
    false_positive_alerts: int

    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int


class AlertsBySeverityResponse(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class AlertsByStatusResponse(BaseModel):
    open: int
    investigating: int
    resolved: int
    false_positive: int

class DashboardSummary(BaseModel):
    """
    Summary statistics displayed on the SOC dashboard.
    """

    total_events: int
    total_alerts: int
    open_alerts: int

    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int


class RecentAlert(BaseModel):
    """
    Simplified alert information for the SOC dashboard.
    """

    id: int
    agent_id: str
    security_event_id: int

    alert_type: str
    severity: str

    title: str
    description: str
    status: str

    created_at: datetime


# --------------------------------------------------
# Recent Alerts Response
# --------------------------------------------------

class RecentAlertsResponse(BaseModel):
    """
    Latest security alerts for the SOC dashboard.
    """

    total: int
    alerts: list[RecentAlert]

# ==================================================
# Recent Security Events
# ==================================================

class RecentSecurityEvent(BaseModel):
    id: int
    agent_id: str
    channel: str
    event_id: int
    record_id: int
    event_type: str | None
    source: str | None
    computer: str | None
    event_timestamp: datetime
    severity: str
    is_suspicious: bool
    analysis_reason: str | None
    received_at: datetime

    class Config:
        from_attributes = True


class RecentSecurityEventsResponse(BaseModel):
    total: int
    events: list[RecentSecurityEvent]