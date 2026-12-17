from datetime import datetime

from pydantic import BaseModel


class HeartbeatRequest(BaseModel):
    hostname: str | None = None
    ip_address: str | None = None
    status: str = "online"


class HeartbeatResponse(BaseModel):
    success: bool
    message: str
    agent_id: str
    status: str
    last_seen: datetime