
from datetime import datetime, timedelta, timezone
import logging

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from server.database.models.alert import Alert
from server.database.models.security_event import SecurityEvent
from server.database.session import get_db
from server.schemas.dashboard import (
    RecentAlertsResponse,
    RecentSecurityEventsResponse,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Dashboard"])


# ============================================================
# MITRE ATT&CK Progression Stages
# ============================================================

MITRE_STAGES = [
    {
        "id": 1,
        "name": "INITIAL ACCESS",
        "tactic": "initial_access",
        "aliases": ["initial_access", "initial access"],
    },
    {
        "id": 2,
        "name": "EXECUTION",
        "tactic": "execution",
        "aliases": ["execution"],
    },
    {
        "id": 3,
        "name": "PERSISTENCE",
        "tactic": "persistence",
        "aliases": ["persistence"],
    },
    {
        "id": 4,
        "name": "PRIV ESCALATION",
        "tactic": "privilege_escalation",
        "aliases": [
            "privilege_escalation",
            "privilege escalation",
            "privilege-escalation",
        ],
    },
    {
        "id": 5,
        "name": "DEFENSE EVASION",
        "tactic": "defense_evasion",
        "aliases": [
            "defense_evasion",
            "defense evasion",
            "defense-evasion",
        ],
    },
    {
        "id": 6,
        "name": "CRED ACCESS",
        "tactic": "credential_access",
        "aliases": [
            "credential_access",
            "credential access",
            "credential-access",
        ],
    },
    {
        "id": 7,
        "name": "DISCOVERY",
        "tactic": "discovery",
        "aliases": ["discovery"],
    },
    {
        "id": 8,
        "name": "C2 BEACONING",
        "tactic": "command_and_control",
        "aliases": [
            "command_and_control",
            "command and control",
            "command-and-control",
        ],
    },
]


# ============================================================
# Dashboard Summary
# ============================================================

@router.get("/dashboard/summary")
def get_dashboard_summary(
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Return dashboard statistics, host risk, and MITRE ATT&CK
    progression stages based on suspicious events from the
    last 24 hours.
    """

    # --------------------------------------------------------
    # Prevent browser/proxy caching
    # --------------------------------------------------------

    response.headers["Cache-Control"] = (
        "no-cache, no-store, must-revalidate"
    )
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"

    # Refresh ORM objects where possible.
    db.expire_all()

    # Use timezone-aware UTC for the 24-hour lookback.
    cutoff_time = datetime.now(timezone.utc) - timedelta(hours=24)

    # --------------------------------------------------------
    # 1. Overall Event Statistics
    # --------------------------------------------------------

    event_stats = (
        db.query(
            func.count(SecurityEvent.id).label("total_events"),

            func.count(
                case(
                    (SecurityEvent.is_suspicious.is_(True), 1)
                )
            ).label("suspicious_events"),

            func.count(
                case(
                    (func.lower(SecurityEvent.severity) == "critical", 1)
                )
            ).label("critical_count"),

            func.count(
                case(
                    (func.lower(SecurityEvent.severity) == "high", 1)
                )
            ).label("high_count"),
        )
        .first()
    )

    total_events = event_stats.total_events or 0
    suspicious_events = event_stats.suspicious_events or 0
    critical_count = event_stats.critical_count or 0
    high_count = event_stats.high_count or 0

    # --------------------------------------------------------
    # 2. Recent Suspicious Events for MITRE Stage Analysis
    # --------------------------------------------------------

    active_records = (
        db.query(
            SecurityEvent.mitre_tactic,
            SecurityEvent.mitre_technique_id,
            SecurityEvent.mitre_technique_name,
        )
        .filter(
            SecurityEvent.is_suspicious.is_(True),
            SecurityEvent.mitre_tactic.isnot(None),
            SecurityEvent.event_timestamp >= cutoff_time,
        )
        .order_by(SecurityEvent.event_timestamp.desc())
        .all()
    )

    # Store all observed techniques for each normalized tactic.
    # Newest matching records are processed first.
    tactic_map = {}

    for tactic, technique_id, technique_name in active_records:
        if not tactic:
            continue

        clean_tactic = tactic.strip().lower()

        if not clean_tactic:
            continue

        if clean_tactic not in tactic_map:
            tactic_map[clean_tactic] = {
                "technique_ids": [],
                "technique_names": [],
            }

        if technique_id and technique_id not in tactic_map[clean_tactic][
            "technique_ids"
        ]:
            tactic_map[clean_tactic]["technique_ids"].append(technique_id)

        if technique_name and technique_name not in tactic_map[clean_tactic][
            "technique_names"
        ]:
            tactic_map[clean_tactic]["technique_names"].append(technique_name)

    # --------------------------------------------------------
    # 3. Build the Eight Dashboard Stages
    # --------------------------------------------------------

    stages = []

    for stage in MITRE_STAGES:
        matching_tactic = next(
            (
                alias
                for alias in stage["aliases"]
                if alias in tactic_map
            ),
            None,
        )

        active = matching_tactic is not None

        if active:
            observed = tactic_map[matching_tactic]

            technique_ids = observed["technique_ids"]
            technique_names = observed["technique_names"]

            # Preserve multiple techniques rather than silently
            # discarding all but one.
            technique_display = (
                ", ".join(technique_ids)
                if technique_ids
                else (
                    ", ".join(technique_names)
                    if technique_names
                    else "Active - technique unspecified"
                )
            )
        else:
            technique_display = "-"

        stages.append(
            {
                "id": stage["id"],
                "name": stage["name"],
                "tactic": stage["tactic"],
                "active": active,
                "technique": technique_display,
            }
        )

    total_active_stages = sum(
        1 for stage in stages if stage["active"]
    )

    # --------------------------------------------------------
    # 4. Threat Status
    # --------------------------------------------------------

    if total_active_stages > 0:
        stage_word = "STAGE" if total_active_stages == 1 else "STAGES"
        status_label = (
            f"INTRUSION INDICATORS DETECTED "
            f"({total_active_stages} {stage_word})"
        )
    else:
        status_label = "SECURE / DORMANT"

    # --------------------------------------------------------
    # 5. Alert Count
    # --------------------------------------------------------

    total_alerts = (
        db.query(func.count(Alert.id))
        .filter(func.lower(Alert.status) == "open")
        .scalar()
        or 0
    )

    # --------------------------------------------------------
    # 6. Severity Distribution
    # --------------------------------------------------------

    severity_counts = (
        db.query(
            func.lower(SecurityEvent.severity),
            func.count(SecurityEvent.id),
        )
        .group_by(func.lower(SecurityEvent.severity))
        .all()
    )

    severity_distribution = {
        severity or "unknown": count
        for severity, count in severity_counts
    }

    # --------------------------------------------------------
    # 7. Host Risk Score
    # --------------------------------------------------------

    host_risk_score = min(
        100,
        (critical_count * 30)
        + (high_count * 15)
        + (suspicious_events * 2),
    )

    # --------------------------------------------------------
    # 8. Threat Level
    # --------------------------------------------------------

    if total_active_stages >= 4 or host_risk_score >= 75:
        threat_level = "CRITICAL"
    elif total_active_stages >= 2 or host_risk_score >= 40:
        threat_level = "HIGH"
    elif total_active_stages == 1 or suspicious_events > 0:
        threat_level = "MEDIUM"
    else:
        threat_level = "LOW"

    # --------------------------------------------------------
    # 9. Response
    # --------------------------------------------------------

    return {
        "status": "success",

        # Existing summary fields
        "host_risk_score": host_risk_score,
        "host_risk_level": (
            "CRITICAL"
            if host_risk_score >= 75
            else "ELEVATED"
            if host_risk_score >= 40
            else "SECURE"
        ),
        "total_events": total_events,
        "suspicious_events": suspicious_events,
        "total_alerts": total_alerts,
        "severity_distribution": severity_distribution,

        # Threat assessment
        "threat_level": threat_level,
        "total_logs": total_events,
        "open_incidents": 0,
        "host_risk_index": host_risk_score,

        # MITRE ATT&CK progression chain
        "progression_chain": {
            "status_banner": status_label,
            "active_stages_count": total_active_stages,
            "stages": stages,
        },
    }


# ============================================================
# Recent Alerts
# ============================================================

@router.get(
    "/recent-alerts",
    response_model=RecentAlertsResponse,
)
def get_recent_alerts(
    limit: int = Query(
        default=10,
        ge=1,
        le=100,
        description="Maximum number of recent alerts to return",
    ),
    db: Session = Depends(get_db),
):
    """
    Return the most recent security alerts.
    """

    alerts = (
        db.query(Alert)
        .order_by(Alert.created_at.desc())
        .limit(limit)
        .all()
    )

    return {
        "total": len(alerts),
        "alerts": alerts,
    }


# ============================================================
# Recent Security Events
# ============================================================

@router.get(
    "/dashboard/recent-events",
    response_model=RecentSecurityEventsResponse,
)
def get_recent_events(
    limit: int = Query(
        default=10,
        ge=1,
        le=100,
        description="Maximum number of recent events to return",
    ),
    db: Session = Depends(get_db),
):
    """
    Return the most recent normalized security events.
    """

    events = (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.event_timestamp.desc())
        .limit(limit)
        .all()
    )

    return {
        "total": len(events),
        "events": events,
    }
