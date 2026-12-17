from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from server.database.models.agent import Agent
from server.database.session import get_db
from server.schemas.system_info import (
    SystemInfoRequest,
    SystemInfoResponse,
)
from server.security.dependencies import authenticate_agent


router = APIRouter(
    prefix="/agents",
    tags=["Agent System Information"],
)


@router.post(
    "/system-info",
    response_model=SystemInfoResponse,
)
def update_system_information(
    data: SystemInfoRequest,
    db: Session = Depends(get_db),
    agent: Agent = Depends(authenticate_agent),
):
    """
    Receive and update system information
    from an authenticated AI SOC Agent.
    """

    # --------------------------------------------------
    # Update agent information
    # --------------------------------------------------

    agent.hostname = data.hostname
    agent.username = data.username
    agent.os_name = data.os_name
    agent.os_version = data.os_version
    agent.os_release = data.os_release
    agent.architecture = data.architecture
    agent.ip_address = data.ip_address
    agent.mac_address = data.mac_address
    agent.cpu_count = data.cpu_count

    # --------------------------------------------------
    # Commit changes
    # --------------------------------------------------

    db.commit()

    # Refresh object from database
    db.refresh(agent)

    # --------------------------------------------------
    # Return response
    # --------------------------------------------------

    return SystemInfoResponse(
        success=True,
        message="System information updated successfully",
        agent_id=agent.agent_id,
        hostname=agent.hostname,
        updated=True,
    )