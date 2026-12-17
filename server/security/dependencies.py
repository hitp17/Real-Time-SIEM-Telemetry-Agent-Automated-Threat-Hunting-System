from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from server.database.models.agent import Agent
from server.database.session import get_db
from server.security.api_key import verify_api_key


security = HTTPBearer(
    auto_error=False
)


def authenticate_agent(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> Agent:
    """
    Authenticate an AI SOC Agent using:

        Authorization: Bearer <API_KEY>

    Returns the authenticated Agent database object.
    """

    # --------------------------------------------------
    # Check Authorization header
    # --------------------------------------------------

    if credentials is None:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )

    # --------------------------------------------------
    # Extract API key
    # --------------------------------------------------

    api_key = credentials.credentials

    # --------------------------------------------------
    # Find active agents
    # --------------------------------------------------

    agents = (
        db.query(Agent)
        .filter(
            Agent.is_active.is_(True)
        )
        .all()
    )

    # --------------------------------------------------
    # Verify API key against stored hashes
    # --------------------------------------------------

    for agent in agents:

        if verify_api_key(
            api_key,
            agent.api_key_hash
        ):

            return agent

    # --------------------------------------------------
    # Authentication failed
    # --------------------------------------------------

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid authentication credentials",
        headers={
            "WWW-Authenticate": "Bearer"
        },
    )