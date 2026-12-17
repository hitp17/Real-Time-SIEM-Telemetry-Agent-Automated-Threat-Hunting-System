import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from server.database.models.alert import Alert
from server.database.models.incident import Incident
from server.database.models.security_event import SecurityEvent
from server.api.routes.ws import ws_manager

logger = logging.getLogger(__name__)

class IncidentService:
    """
    Correlates multiple disparate alerts into unified multi-stage incidents,
    reconstructing chronological event timelines and MITRE execution paths.
    """

    @classmethod
    def correlate_alerts_into_incident(cls, db: Session, host: str, new_alert: Alert) -> Incident:
        now = datetime.now(timezone.utc)
        window_cutoff = now - timedelta(minutes=30)

        # Look for an existing open incident for this host within the window
        incident = (
            db.query(Incident)
            .filter(
                Incident.host == host,
                Incident.status.in_(["OPEN", "INVESTIGATING"]),
                Incident.updated_at >= window_cutoff,
            )
            .order_by(Incident.updated_at.desc())
            .first()
        )

        if not incident:
            # 28. Incident Creation: New composite incident
            incident = Incident(
                title=f"Multi-Stage Security Intrusion Detected on {host}",
                host=host,
                status="OPEN",
                severity=new_alert.severity,
                risk_score=getattr(new_alert, "risk_score", 50),
                created_at=now,
                updated_at=now,
                summary=f"Incident opened with initial trigger: {new_alert.title}",
                attack_path=[]
            )
            db.add(incident)
            db.commit()
            db.refresh(incident)

        # Associate alert if not linked
        if new_alert not in incident.alerts:
            incident.alerts.append(new_alert)

        # 30. Calculate Incident MITRE Attack Path
        # Aggregate all unique tactics seen across alerts on this incident
        tactics = []
        for a in incident.alerts:
            t = getattr(a, "mitre_tactic", None)
            if t and t not in tactics:
                tactics.append(t)
        
        incident.attack_path = tactics
        incident.risk_score = min(100, max([getattr(a, "risk_score", 50) for a in incident.alerts] + [len(tactics) * 20]))
        
        # Max severity
        severities = [getattr(a, "severity", "medium").lower() for a in incident.alerts]
        if "critical" in severities or incident.risk_score >= 80:
            incident.severity = "critical"
        elif "high" in severities or incident.risk_score >= 60:
            incident.severity = "high"
        else:
            incident.severity = "medium"

        incident.updated_at = now
        db.commit()
        db.refresh(incident)

        ws_manager.broadcast_sync({
            "type": "INCIDENT_UPDATE",
            "incident": {
                "id": incident.id,
                "title": incident.title,
                "host": incident.host,
                "severity": incident.severity,
                "risk_score": incident.risk_score,
                "attack_path": incident.attack_path,
                "alerts_count": len(incident.alerts),
                "updated_at": incident.updated_at.isoformat()
            }
        })

        return incident

    @staticmethod
    def get_incident_forensic_timeline(db: Session, incident_id: int) -> Dict[str, Any]:
        """
        29. Incident Timeline
        Builds a forensic event sequence (e.g. 10:01 4625 -> 10:04 4624 -> 10:05 4672 -> 10:06 1102).
        """
        incident = db.query(Incident).filter(Incident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Incident #{incident_id} not found.")

        # Window covers 15 minutes before incident creation up to the latest update
        start_window = incident.created_at - timedelta(minutes=15)
        end_window = incident.updated_at + timedelta(minutes=5)

        # Pull raw security events for this host during the incident window
        events = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.computer == incident.host,
                SecurityEvent.event_timestamp >= start_window,
                SecurityEvent.event_timestamp <= end_window
            )
            .order_by(SecurityEvent.event_timestamp.asc())
            .all()
        )

        timeline = []
        for ev in events:
            timeline.append({
                "timestamp": ev.event_timestamp.strftime("%H:%M:%S") if ev.event_timestamp else "--:--:--",
                "event_id": ev.event_id,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "mitre_tactic": ev.mitre_tactic or "—",
                "mitre_technique_id": ev.mitre_technique_id or "—",
                "description": ev.analysis_reason or ev.raw_message or ""
            })

        return {
            "incident_id": incident.id,
            "title": incident.title,
            "host": incident.host,
            "status": incident.status,
            "severity": incident.severity,
            "risk_score": incident.risk_score,
            "attack_path": incident.attack_path or [],
            "timeline": timeline
        }

incident_service = IncidentService()