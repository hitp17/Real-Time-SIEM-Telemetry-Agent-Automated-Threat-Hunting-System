from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from server.database.models.security_event import SecurityEvent


class BruteForceDetector:
    """
    Detects multiple failed Windows logon attempts.
    """

    FAILED_LOGON_EVENT_ID = 4625

    THRESHOLD = 5
    TIME_WINDOW_MINUTES = 5

    @staticmethod
    def check(
        db: Session,
        agent_id: str,
        event_timestamp: datetime,
    ) -> dict:
        """
        Check whether the number of failed logons exceeds
        the brute-force threshold.
        """

        window_start = (
            event_timestamp
            - timedelta(
                minutes=BruteForceDetector.TIME_WINDOW_MINUTES
            )
        )

        failed_attempts = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.agent_id == agent_id,
                SecurityEvent.event_id
                == BruteForceDetector.FAILED_LOGON_EVENT_ID,
                SecurityEvent.event_timestamp >= window_start,
                SecurityEvent.event_timestamp <= event_timestamp,
            )
            .count()
        )

        if failed_attempts >= BruteForceDetector.THRESHOLD:

            return {
                "is_brute_force": True,
                "failed_attempts": failed_attempts,
                "severity": "high",
                "analysis_reason": (
                    f"Possible brute force attack detected: "
                    f"{failed_attempts} failed logon attempts "
                    f"within "
                    f"{BruteForceDetector.TIME_WINDOW_MINUTES} minutes."
                ),
            }

        return {
           "is_brute_force": False,
            "is_suspicious": False,
            "suspicious": False,
            "severity": "info",
            "analysis_reason": None
        }