import asyncio

from fastapi import FastAPI

from config import logger

from server.api.router import api_router
from server.services.agent_monitor_loop import agent_monitor_loop


app = FastAPI(
    title="AI SOC Analyst",
    version="1.0.0",
)


@app.on_event("startup")
async def startup():
    """
    Application startup tasks.
    """

    logger.info("AI SOC Analyst server starting...")

    # --------------------------------------------------
    # Start background agent monitor
    # --------------------------------------------------

    asyncio.create_task(
        agent_monitor_loop()
    )

    logger.info("Agent monitor started.")
    logger.info("Database Ready.")


# ------------------------------------------------------
# API ROUTES
# ------------------------------------------------------

app.include_router(
    api_router,
    prefix="/api/v1",
)