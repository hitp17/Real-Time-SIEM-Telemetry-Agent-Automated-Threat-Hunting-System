from sqlalchemy.orm import Session

from server.database.models.alert import Alert
from server.database.models.security_event import SecurityEvent


class AlertService:
    """
    Handles security alert generation and management.
    """

    # ==================================================
    # ALERT GENERATION
    # ==================================================

    @staticmethod
    def generate_alert(
        db: Session,
        security_event: SecurityEvent,
    ) -> Alert | None:
        """
        Generate an alert when a security event
        requires SOC analyst attention.
        """

        # Only suspicious events generate alerts
        if not security_event.is_suspicious:
            return None

        # Prevent duplicate alerts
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

        # Create alert information
        alert_type = (
            f"Windows Event {security_event.event_id}"
        )

        title = (
            f"Suspicious Windows Event Detected "
            f"(Event ID {security_event.event_id})"
        )

        description = (
            security_event.analysis_reason
            or "Suspicious security activity detected."
        )

        # Create alert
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

    # ==================================================
    # GET ALL ALERTS
    # ==================================================

    @staticmethod
    def get_all_alerts(
        db: Session,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[Alert]:
        """
        Return alerts with optional severity
        and status filtering.
        """

        query = db.query(Alert)

        if severity:
            query = query.filter(
                Alert.severity == severity.lower()
            )

        if status:
            query = query.filter(
                Alert.status == status.lower()
            )

        return (
            query
            .order_by(Alert.created_at.desc())
            .limit(limit)
            .all()
        )

    # ==================================================
    # GET ALERT BY ID
    # ==================================================

    @staticmethod
    def get_alert_by_id(
        db: Session,
        alert_id: int,
    ) -> Alert | None:
        """
        Return one alert using its database ID.
        """

        return (
            db.query(Alert)
            .filter(Alert.id == alert_id)
            .first()
        )

    # ==================================================
    # GET OPEN ALERTS
    # ==================================================

    @staticmethod
    def get_open_alerts(
        db: Session,
        limit: int = 100,
    ) -> list[Alert]:
        """
        Return all currently open alerts.
        """

        return (
            db.query(Alert)
            .filter(Alert.status == "open")
            .order_by(Alert.created_at.desc())
            .limit(limit)
            .all()
        )

    # ==================================================
    # UPDATE ALERT STATUS
    # ==================================================

    @staticmethod
    def update_alert_status(
        db: Session,
        alert_id: int,
        status: str,
    ) -> Alert | None:
        """
        Update the status of an existing alert.

        Allowed statuses:
        open
        acknowledged
        closed
        """

        allowed_statuses = {
            "open",
            "acknowledged",
            "closed",
        }

        status = status.lower()

        if status not in allowed_statuses:
            raise ValueError(
                "Invalid alert status. "
                "Allowed values: open, acknowledged, closed."
            )

        alert = (
            db.query(Alert)
            .filter(Alert.id == alert_id)
            .first()
        )

        if not alert:
            return None

        alert.status = status

        db.commit()

        db.refresh(alert)

        return alert