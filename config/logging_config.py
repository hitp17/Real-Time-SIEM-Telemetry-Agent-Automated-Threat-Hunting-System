from pathlib import Path

from loguru import logger

# Create log directories
LOG_DIR = Path("logs")
SERVER_LOG_DIR = LOG_DIR / "server"
AGENT_LOG_DIR = LOG_DIR / "agent"
ERROR_LOG_DIR = LOG_DIR / "errors"

SERVER_LOG_DIR.mkdir(parents=True, exist_ok=True)
AGENT_LOG_DIR.mkdir(parents=True, exist_ok=True)
ERROR_LOG_DIR.mkdir(parents=True, exist_ok=True)

# Remove default logger
logger.remove()

# Console logging
logger.add(
    sink=lambda msg: print(msg, end=""),
    level="INFO",
    format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
           "<level>{level}</level> | "
           "{message}",
)

# Server log file
logger.add(
    SERVER_LOG_DIR / "server.log",
    rotation="10 MB",
    retention="30 days",
    level="INFO",
)

# Error log file
logger.add(
    ERROR_LOG_DIR / "error.log",
    rotation="10 MB",
    retention="30 days",
    level="ERROR",
)

__all__ = ["logger"]