from pydantic import BaseModel
from typing import Optional


class AgentRegistration(BaseModel):
    """
    Information sent by an endpoint when it
    registers with the AI SOC server.
    """

    # --------------------------------------------------
    # Endpoint Identity
    # --------------------------------------------------

    machine_guid: Optional[str] = None

    # --------------------------------------------------
    # Host Information
    # --------------------------------------------------

    hostname: str

    username: Optional[str] = None

    # --------------------------------------------------
    # Operating System
    # --------------------------------------------------

    os_name: str

    os_version: Optional[str] = None

    os_release: Optional[str] = None

    architecture: Optional[str] = None

    # --------------------------------------------------
    # Network
    # --------------------------------------------------

    ip_address: Optional[str] = None

    mac_address: Optional[str] = None

    # --------------------------------------------------
    # Hardware
    # --------------------------------------------------

    cpu_count: Optional[int] = None

    # --------------------------------------------------
    # Agent
    # --------------------------------------------------

    agent_version: str


class AgentResponse(BaseModel):
    """
    Response returned by the server after
    successful agent registration.
    """

    success: bool

    agent_id: str

    api_key: str

    message: str