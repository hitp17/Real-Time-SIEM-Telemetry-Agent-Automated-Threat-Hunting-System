from datetime import datetime

from pydantic import BaseModel, Field


class AlertResponse(BaseModel):
    """
    Alert returned by the AI SOC API.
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

    updated_at: datetime

    class Config:
        from_attributes = True


class AlertStatusUpdate(BaseModel):
    """
    Request for updating an alert status.
    """

    status: str = Field(
        ...,
        description=(
            "New alert status. "
            "Allowed values: open, acknowledged, closed"
        ),
    )


class AlertListResponse(BaseModel):
    """
    Response containing multiple alerts.
    """

    total: int

    alerts: list[AlertResponse]

class AlertListResponse(BaseModel):
    """
    Paginated security alert response.
    """

    total: int

    alerts: list[AlertResponse]