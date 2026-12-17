from datetime import datetime, timezone

from sqlalchemy.orm import Session

from server.database.models.agent import Agent


class HeartbeatService:

    @staticmethod
    def process_heartbeat(
        db: Session,
        agent: Agent,
        hostname: str | None = None,
        ip_address: str | None = None,
        status: str = "online",
    ) -> Agent:

        now = datetime.now(timezone.utc)

        # Update hostname if provided
        if hostname:
            agent.hostname = hostname

        # Update IP if provided
        if ip_address:
            agent.ip_address = ip_address

        # Agent is alive
        agent.status = status
        agent.last_seen = now
        agent.updated_at = now

        db.commit()
        db.refresh(agent)

        return agent