# server/services/alert_manager.py
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session
from server.services.soar_dispatcher import soar_dispatcher
from server.database.models.alert import Alert
from server.api.routes.ws import ws_manager
from server.services.incident_service import incident_service
logger = logging.getLogger(__name__)


class AlertStatus(str, Enum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class AlertSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertManager:
    """
    Centralized Alert Management Engine:
    - Deduplicates identical detections within a rolling window.
    - Tracks complete alert lifecycle progression.
    - Manages multi-variable severity, risk scores, and MITRE mapping.
    """

    @staticmethod
    def generate_fingerprint(detection_type: str, host: str, user: str) -> str:
        """Fingerprint based on Same detection + Same host + Same user."""
        raw = f"{detection_type.strip().lower()}:{host.strip().lower()}:{user.strip().lower()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def ingest_or_deduplicate_alert(
        cls,
        db: Session,
        title: str,
        detection_type: str,
        host: str,
        user: str = "SYSTEM",
        severity: str = "medium",
        risk_score: int = 50,
        mitre_tactic: Optional[str] = None,
        mitre_technique_id: Optional[str] = None,
        mitre_technique_name: Optional[str] = None,
        description: str = "",
        raw_event_id: Optional[int] = None,
        window_minutes: int = 15,
    ) -> Alert:
        now = datetime.now(timezone.utc)
        fingerprint = cls.generate_fingerprint(detection_type, host, user)
        window_cutoff = now - timedelta(minutes=window_minutes)

        # Look for an active (non-resolved) alert within the dedup window
        active_alert = (
            db.query(Alert)
            .filter(
                Alert.dedup_fingerprint == fingerprint,
                Alert.status.in_([AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.INVESTIGATING]),
                Alert.last_seen >= window_cutoff,
            )
            .order_by(Alert.last_seen.desc())
            .first()
        )

        if active_alert:
            # ----------------------------------------------------
            # Deduplication Path: Increment count & bump timestamp
            # ----------------------------------------------------
            active_alert.occurrence_count = (active_alert.occurrence_count or 1) + 1
            active_alert.last_seen = now
            # Escalate risk score slightly as repeated occurrences accumulate
            active_alert.risk_score = min(100, (active_alert.risk_score or risk_score) + 2)
            active_alert.description = (
                f"{description} (Aggregated: {active_alert.occurrence_count} occurrences detected)"
            )
            db.commit()

            
            db.refresh(active_alert)
            logger.info(
                f"[ALERT DEDUP] Merged into Alert #{active_alert.id} ({detection_type} on {host}). "
                f"Count: {active_alert.occurrence_count}"
            )
            broadcast_alert = active_alert
        else:
            # ----------------------------------------------------
            # New Alert Creation Path
            # ----------------------------------------------------
            new_alert = Alert(
                title=title,
                alert_type=detection_type,
                host=host,
                severity=severity.lower(),
                status=AlertStatus.NEW,
                risk_score=min(100, max(0, risk_score)),
                occurrence_count=1,
                first_seen=now,
                last_seen=now,
                dedup_fingerprint=fingerprint,
                mitre_tactic=mitre_tactic,
                mitre_technique_id=mitre_technique_id,
                mitre_technique_name=mitre_technique_name,
                description=description,
            )
            db.add(new_alert)
            db.commit()
            incident_service.correlate_alerts_into_incident(db, host=host, new_alert=broadcast_alert)
            db.refresh(new_alert)
            logger.warning(f"[NEW ALERT #{new_alert.id}] {title} on {host} [{severity.upper()}]")
            broadcast_alert = new_alert

            soar_dispatcher.evaluate_and_respond(
            db=db,
            alert=broadcast_alert,
            context={"user": user, "source_ip": "192.168.1.105"}
        )

        # Broadcast live alert update to dashboard
        ws_manager.broadcast_sync({
            "type": "ALERT_UPDATE",
            "alert": {
                "id": broadcast_alert.id,
                "title": broadcast_alert.title,
                "host": broadcast_alert.host,
                "severity": broadcast_alert.severity,
                "status": broadcast_alert.status,
                "occurrence_count": broadcast_alert.occurrence_count,
                "risk_score": broadcast_alert.risk_score,
                "mitre_technique_id": broadcast_alert.mitre_technique_id or "—",
                "last_seen": broadcast_alert.last_seen.isoformat(),
            }
        })

        return broadcast_alert

    @staticmethod
    def transition_alert_status(
        db: Session,
        alert_id: int,
        new_status: str,
        analyst: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Alert:
        """Transitions alert across the defined lifecycle states."""
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if not alert:
            raise ValueError(f"Alert with ID {alert_id} not found.")

        normalized_status = new_status.upper()
        if normalized_status not in AlertStatus.__members__:
            raise ValueError(f"Invalid status: {new_status}. Allowed: {list(AlertStatus.__members__.keys())}")

        alert.status = normalized_status
        if analyst:
            alert.assigned_to = analyst
        if reason:
            alert.resolution_reason = reason

        db.commit()
        db.refresh(alert)

        ws_manager.broadcast_sync({
            "type": "ALERT_STATUS_CHANGED",
            "alert_id": alert.id,
            "status": alert.status,
            "analyst": alert.assigned_to,
        })
        return alert


alert_manager = AlertManager()