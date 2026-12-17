import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Union
from fastapi import APIRouter, Depends, Query, HTTPException, Header, status
from sqlalchemy.orm import Session
from sqlalchemy import desc, or_, func

from server.database.session import get_db
from server.database.models.agent import Agent
from server.database.models.security_event import SecurityEvent

try:
    from server.services.event_service import event_service
except ImportError:
    from server.services.event_service import EventService
    event_service = EventService()

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Security Events & Telemetry"])


@router.get("/")
@router.get("/events/")
@router.get("/events")
def list_events(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, le=500),
    host: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    event_id: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    mitre_technique: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    time_window: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db)
):
    query = db.query(SecurityEvent)

    # 1. Host Filter
    if host and host.strip() and "all" not in host.lower():
        query = query.filter(
            (SecurityEvent.computer.ilike(f"%{host.strip()}%")) |
            (SecurityEvent.agent_id == host.strip())
        )

    # 2. Category Resolution
    if category and category.strip() and category.strip().lower() not in ("all", "all categories"):
        cat = category.strip().lower()

        CATEGORY_TAXONOMY = {
            "authentication": {
                "event_ids": [4624, 4625, 4648, 4672, 4778, 4779, 4740],
                "keywords": ["auth", "logon", "login", "credential", "privilege"]
            },
            "execution": {
                "event_ids": [4688, 1, 4104, 4103, 7045],
                "keywords": ["execution", "process", "powershell", "script", "cmd"]
            },
            "account_management": {
                "event_ids": [4720, 4722, 4724, 4728, 4732, 4738, 4798],
                "keywords": ["account", "persistence", "group", "user", "privilege_escalation"]
            },
            "defense_evasion": {
                "event_ids": [1102, 5001, 7],
                "keywords": ["defense_evasion", "evasion", "tamper", "disabled", "clear"]
            },
            "network": {
                "event_ids": [5156, 5157, 3, 22],
                "keywords": ["network", "dns", "firewall", "connect", "command_and_control"]
            },
            "persistence": {
                "event_ids": [4720, 4728, 4732, 4697, 7045, 12, 13, 5861],
                "keywords": ["persistence", "runkey", "service", "autorun"]
            },
            "file_system": {
                "event_ids": [11],
                "keywords": ["file", "disk", "integrity"]
            },
            "powershell": {
                "event_ids": [4104, 4103],
                "keywords": ["powershell", "scriptblock"]
            },
            "sysmon": {
                "event_ids": [1, 3, 7, 11, 12, 13, 22],
                "keywords": ["sysmon"]
            },
            "system": {
                "event_ids": [7045, 7040],
                "keywords": ["system", "service"]
            },
            "security": {
                "event_ids": [4624, 4625, 4688, 4720, 1102],
                "keywords": ["security", "audit"]
            }
        }

        tax = None
        for key, val in CATEGORY_TAXONOMY.items():
            if key in cat:
                tax = val
                break

        if tax:
            cat_filters = [
                SecurityEvent.event_id.in_(tax["event_ids"]),
                SecurityEvent.channel.ilike(f"%{cat}%")
            ]
            if hasattr(SecurityEvent, "category"):
                for kw in tax["keywords"]:
                    cat_filters.append(SecurityEvent.category.ilike(f"%{kw}%"))
            if hasattr(SecurityEvent, "event_type"):
                for kw in tax["keywords"]:
                    cat_filters.append(SecurityEvent.event_type.ilike(f"%{kw}%"))

            query = query.filter(or_(*cat_filters))
        else:
            conds = [SecurityEvent.channel.ilike(f"%{cat}%")]
            if hasattr(SecurityEvent, "category"):
                conds.append(SecurityEvent.category.ilike(f"%{cat}%"))
            if hasattr(SecurityEvent, "event_type"):
                conds.append(SecurityEvent.event_type.ilike(f"%{cat}%"))
            query = query.filter(or_(*conds))

    # 3. Severity Filter
    if severity and severity.strip() and severity.strip().lower() not in ("all", "all severities"):
        if hasattr(SecurityEvent, "severity"):
            query = query.filter(func.lower(SecurityEvent.severity) == severity.strip().lower())

    # 4. Event ID Filter
    if event_id and event_id.strip() and event_id.strip().lower() not in ("all", ""):
        try:
            eid_int = int(event_id.strip())
            query = query.filter(SecurityEvent.event_id == eid_int)
        except ValueError:
            pass

    # 5. Event Type Filter
    if event_type and event_type.strip() and event_type.strip().lower() not in ("all", "all event types"):
        if hasattr(SecurityEvent, "event_type"):
            query = query.filter(SecurityEvent.event_type.ilike(f"%{event_type.strip()}%"))

    # 6. MITRE Technique / Tactic Filter
    if mitre_technique and mitre_technique.strip() and mitre_technique.strip().lower() not in ("all", ""):
        conds = []
        if hasattr(SecurityEvent, "mitre_technique_id"):
            conds.append(SecurityEvent.mitre_technique_id.ilike(f"%{mitre_technique.strip()}%"))
        if hasattr(SecurityEvent, "mitre_tactic"):
            conds.append(SecurityEvent.mitre_tactic.ilike(f"%{mitre_technique.strip()}%"))
        if conds:
            query = query.filter(or_(*conds))

    # 7. Status Filter
    if status and status.strip() and hasattr(SecurityEvent, "is_suspicious"):
        st = status.strip().lower()
        if "suspicious" in st:
            query = query.filter(SecurityEvent.is_suspicious == True)
        elif "benign" in st or "normal" in st:
            query = query.filter(SecurityEvent.is_suspicious == False)

    # 8. Time Window Filter
    now = datetime.now(timezone.utc)
    if time_window and time_window.strip() and hasattr(SecurityEvent, "event_timestamp"):
        tw = time_window.strip().lower()
        if "today" in tw:
            today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            query = query.filter(SecurityEvent.event_timestamp >= today_start)
        elif "15m" in tw:
            query = query.filter(SecurityEvent.event_timestamp >= now - timedelta(minutes=15))
        elif "1h" in tw or "hour" in tw:
            query = query.filter(SecurityEvent.event_timestamp >= now - timedelta(hours=1))
        elif "24h" in tw:
            query = query.filter(SecurityEvent.event_timestamp >= now - timedelta(hours=24))
        elif "7d" in tw:
            query = query.filter(SecurityEvent.event_timestamp >= now - timedelta(days=7))

    # 9. Free-Text Search
    if search and search.strip():
        term = f"%{search.strip()}%"
        search_conds = []
        for col in ["raw_message", "analysis_reason", "event_type", "computer"]:
            if hasattr(SecurityEvent, col):
                search_conds.append(getattr(SecurityEvent, col).ilike(term))
        if search_conds:
            query = query.filter(or_(*search_conds))

    total_matched = query.count()
    query = query.order_by(SecurityEvent.id.desc())
    events = query.offset(skip).limit(limit).all()

    formatted_events = []
    for ev in events:
        ts = getattr(ev, "event_timestamp", None)
        cat = getattr(ev, "category", None) or getattr(ev, "channel", None) or getattr(ev, "event_type", "Telemetry")

        formatted_events.append({
            "id": getattr(ev, "id", None),
            "event_timestamp": ts.isoformat() if hasattr(ts, "isoformat") else str(ts) if ts else None,
            "event_id": getattr(ev, "event_id", 0),
            "event_type": getattr(ev, "event_type", ""),
            "category": cat,
            "computer": getattr(ev, "computer", ""),
            "severity": getattr(ev, "severity", "low"),
            "risk_score": getattr(ev, "risk_score", 0) if hasattr(ev, "risk_score") else getattr(ev, "risk", 0),
            "is_suspicious": getattr(ev, "is_suspicious", False),
            "mitre_tactic": getattr(ev, "mitre_tactic", None),
            "mitre_technique_id": getattr(ev, "mitre_technique_id", None),
            "analysis_reason": getattr(ev, "analysis_reason", None) or getattr(ev, "raw_message", ""),
            "message_data": getattr(ev, "message_data", {}) or {}
        })

    return {
        "total": total_matched,
        "page": (skip // limit) + 1 if limit else 1,
        "limit": limit,
        "events": formatted_events
    }


@router.post("/ingest")
@router.post("/events/ingest")
def ingest_events(
    payload: Union[List[Dict[str, Any]], Dict[str, Any]], 
    x_agent_id: Optional[str] = Header(None),
    db: Session = Depends(get_db)
):
    # Support both direct list format [...] and wrapped format {"events": [...]}
    if isinstance(payload, list):
        events_list = payload
    elif isinstance(payload, dict):
        events_list = payload.get("events", [])
    else:
        events_list = []

    if not events_list:
        return {"status": "ok", "ingested": 0}

    effective_agent_id = x_agent_id or events_list[0].get("agent_id")
    now_utc = datetime.now(timezone.utc)

    if effective_agent_id:
        agent_rec = db.query(Agent).filter(Agent.agent_id == str(effective_agent_id)).first()
        if agent_rec:
            # 1. ALWAYS update heartbeat so Connection State remains "Connected"
            agent_rec.last_seen = now_utc
            agent_rec.status = "Online"

            # 2. Check Security Gate
            if getattr(agent_rec, "approval_status", "APPROVED") == "REJECTED":
                db.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Agent '{agent_rec.hostname}' has been rejected by Admin."
                )

            # 3. Check Collection State
            is_collecting = getattr(agent_rec, "is_ingesting", True)
            if is_collecting is None:
                is_collecting = True

            is_heartbeat_only = all(
                ev.get("source") in ("SOC-Agent-Heartbeat", "SOC-Agent-Init") 
                for ev in events_list
            )

            # 4. IF THIS IS A HEARTBEAT ONLY: update health and EXIT without DB event insertion
            if is_heartbeat_only:
                db.commit()
                return {"status": "ok", "heartbeat": True, "collection_status": "Running" if is_collecting else "Stopped"}

            # 5. If collection is paused by Admin, drop telemetry logs
            if not is_collecting:
                db.commit()
                return {
                    "status": "paused", 
                    "ingested": 0, 
                    "detail": "Log collection is paused. Health connection remains active."
                }

            # 6. Actual event logs received: update last_log_time timestamp
            agent_rec.last_log_time = now_utc
            db.commit()

    # 7. Strip out any heartbeat records so they never violate DB unique constraints
    clean_events = [
        ev for ev in events_list 
        if ev.get("source") not in ("SOC-Agent-Heartbeat", "SOC-Agent-Init")
    ]

    if not clean_events:
        return {"status": "ok", "ingested": 0}

    return event_service.process_batch(db, clean_events, agent_id=effective_agent_id)

@router.get("/{event_id_or_db_id}")
def get_single_event(event_id_or_db_id: int, db: Session = Depends(get_db)):
    ev = db.query(SecurityEvent).filter(SecurityEvent.id == event_id_or_db_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")

    return {
        "id": ev.id,
        "event_id": ev.event_id,
        "channel": ev.channel,
        "computer": ev.computer,
        "event_timestamp": ev.event_timestamp.isoformat() if ev.event_timestamp else None,
        "event_type": getattr(ev, "event_type", "windows_event"),
        "category": getattr(ev, "category", "Security"),
        "severity": getattr(ev, "severity", "low"),
        "analysis_reason": getattr(ev, "analysis_reason", ev.raw_message),
        "raw_message": ev.raw_message,
        "message_data": ev.message_data or {}
    }