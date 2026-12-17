from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from server.database.models.agent import Agent
from server.database.session import get_db
from server.schemas.heartbeat import (
    HeartbeatRequest,
    HeartbeatResponse,
)
from server.security.dependencies import authenticate_agent
from server.services.heartbeat_service import HeartbeatService


router = APIRouter(
    prefix="/agents",
    tags=["Agent Heartbeat"],
)


@router.post(
    "/heartbeat",
    response_model=HeartbeatResponse,
)
def heartbeat(
    data: HeartbeatRequest,
    db: Session = Depends(get_db),
    agent: Agent = Depends(authenticate_agent),
):

    updated_agent = HeartbeatService.process_heartbeat(
        db=db,
        agent=agent,
        hostname=data.hostname,
        ip_address=data.ip_address,
        status=data.status,
    )

    return HeartbeatResponse(
        success=True,
        message="Heartbeat received",
        agent_id=updated_agent.agent_id,
        status=updated_agent.status,
        last_seen=updated_agent.last_seen,
    )