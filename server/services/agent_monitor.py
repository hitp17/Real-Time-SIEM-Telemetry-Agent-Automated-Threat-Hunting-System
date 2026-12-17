from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from server.database.models.agent import Agent


OFFLINE_THRESHOLD_SECONDS = 90


class AgentMonitor:

    @staticmethod
    def check_agents(db: Session) -> int:

        now = datetime.now(timezone.utc)

        threshold = now - timedelta(
            seconds=OFFLINE_THRESHOLD_SECONDS
        )

        agents = (
            db.query(Agent)
            .filter(
                Agent.is_active.is_(True)
            )
            .all()
        )

        offline_count = 0

        for agent in agents:

            if agent.last_seen is None:
                continue

            if agent.last_seen < threshold:

                if agent.status != "offline":

                    agent.status = "offline"
                    agent.updated_at = now

                    offline_count += 1

        if offline_count > 0:
            db.commit() 

        return offline_count