from sqlalchemy.orm import Session

from server.database.models.alert import Alert
from server.database.models.security_event import SecurityEvent
from server.detection.rule_engine import RuleEngine


class AlertGenerator:
    """
    Generates SOC alerts from suspicious security events.
    """

    @staticmethod
    def generate(
        db: Session,
        security_event: SecurityEvent,
    ) -> Alert | None:

        # ------------------------------------------
        # Only generate alerts for suspicious events
        # with high or critical severity
        # ------------------------------------------

        if not security_event.is_suspicious:
            return None

        if security_event.severity not in (
            "high",
            "critical",
        ):
            return None

        # ------------------------------------------
        # Prevent duplicate alert for same event
        # ------------------------------------------

        existing_alert = (
            db.query(Alert)
            .filter(
                Alert.security_event_id
                == security_event.id
            )
            .first()
        )

        if existing_alert:
            return existing_alert

        # ------------------------------------------
        # Get detection information from RuleEngine
        # ------------------------------------------

        rule_analysis = RuleEngine.analyze_event(
            security_event.event_id
        )

        # ------------------------------------------
        # Default alert information from detection rule
        # ------------------------------------------

        alert_type = rule_analysis.get(
            "event_type",
            "suspicious_activity",
        )

        title = rule_analysis.get(
            "title",
            f"Suspicious Windows Event Detected (Event ID {security_event.event_id})",
        )

        description = (
            security_event.analysis_reason
            or rule_analysis.get(
                "description",
                "Suspicious security activity detected.",
            )
        )

        # ------------------------------------------
        # Special handling for brute-force detection
        # ------------------------------------------

        if (
            security_event.event_id == 4625
            and "brute force" in (
                security_event.analysis_reason or ""
            ).lower()
        ):

            alert_type = "brute_force"
            title = "Possible Brute Force Attack Detected"

        # ------------------------------------------
        # Create alert
        # ------------------------------------------

        alert = Alert(
            agent_id=security_event.agent_id,
            security_event_id=security_event.id,
            alert_type=alert_type,
            severity=security_event.severity,
            title=title,
            description=description,
            status="open",
        )

        db.add(alert)

        return alert