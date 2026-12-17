import asyncio
import logging

from server.database.session import SessionLocal
from server.services.agent_monitor import AgentMonitor


logger = logging.getLogger(__name__)

MONITOR_INTERVAL = 30


async def agent_monitor_loop():
    """
    Continuously monitor registered agents.

    Every 30 seconds, check agent last_seen timestamps
    and mark inactive agents as offline.
    """

    logger.info("Agent monitor loop started.")

    while True:

        db = SessionLocal()

        try:

            offline_count = AgentMonitor.check_agents(db)

            if offline_count > 0:

                logger.warning(
                    "Marked %s agent(s) offline.",
                    offline_count,
                )

        except Exception:

            logger.exception(
                "Agent monitor error."
            )

        finally:

            db.close()

        await asyncio.sleep(
            MONITOR_INTERVAL
        )