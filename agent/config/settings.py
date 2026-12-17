import os


# --------------------------------------------------
# Agent Information
# --------------------------------------------------

AGENT_NAME = os.getenv(
    "AGENT_NAME",
    "AI-SOC-Agent",
)

AGENT_VERSION = os.getenv(
    "AGENT_VERSION",
    "1.0.0",
)


# --------------------------------------------------
# Server Configuration
# --------------------------------------------------

SERVER_URL = os.getenv(
    "SOC_SERVER_URL",
    "http://127.0.0.1:8000",
)


# --------------------------------------------------
# Agent Configuration
# --------------------------------------------------

HEARTBEAT_INTERVAL = int(
    os.getenv(
        "HEARTBEAT_INTERVAL",
        "30",
    )
)

OFFLINE_THRESHOLD = int(
    os.getenv(
        "AGENT_OFFLINE_THRESHOLD",
        "90",
    )
)