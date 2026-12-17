from sqlalchemy import func
from sqlalchemy.orm import Session

from server.database.models.alert import Alert


class DashboardService:
    """
    Service for calculating SOC dashboard statistics.
    """

    @staticmethod
    def get_stats(
        db: Session,
    ) -> dict:
        """
        Calculate alert statistics for the SOC dashboard.
        """

        # ----------------------------------------------
        # Total Alerts
        # ----------------------------------------------

        total_alerts = (
            db.query(func.count(Alert.id))
            .scalar()
        )

        # ----------------------------------------------
        # Alert Status Counts
        # ----------------------------------------------

        open_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.status == "open")
            .scalar()
        )

        investigating_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.status == "investigating")
            .scalar()
        )

        resolved_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.status == "resolved")
            .scalar()
        )

        false_positive_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.status == "false_positive")
            .scalar()
        )

        # ----------------------------------------------
        # Alert Severity Counts
        # ----------------------------------------------

        critical_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity == "critical")
            .scalar()
        )

        high_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity == "high")
            .scalar()
        )

        medium_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity == "medium")
            .scalar()
        )

        low_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity == "low")
            .scalar()
        )

        # ----------------------------------------------
        # Return Dashboard Data
        # ----------------------------------------------

        return {
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "investigating_alerts": investigating_alerts,
            "resolved_alerts": resolved_alerts,
            "false_positive_alerts": false_positive_alerts,
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "medium_alerts": medium_alerts,
            "low_alerts": low_alerts,
        }