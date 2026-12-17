from fastapi import APIRouter
from fastapi import Depends

from server.database.models.agent import Agent
from server.security.dependencies import authenticate_agent


router = APIRouter(
    prefix="/api/v1/auth-test",
    tags=["Authentication"]
)


@router.get("/agent")
async def authenticated_agent(
    agent: Agent = Depends(authenticate_agent),
):
    """
    Test endpoint that only authenticated agents
    can access.
    """

    return {
        "success": True,
        "message": "Agent authentication successful",
        "agent_id": agent.agent_id,
        "hostname": agent.hostname,
    }