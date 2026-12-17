# server/api/routes/security_events.py
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Header,
    HTTPException,
    Query,
    status,
)
from pydantic import BaseModel
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from server.database.models.security_event import SecurityEvent
from server.database.session import SessionLocal, get_db
from server.schemas.event import (
    EventData,
    SecurityEventListResponse,
    SecurityEventResponse,
)
from server.services.event_service import EventService
from server.services.log_category_service import LogCategoryService

logger = logging.getLogger(__name__)

# ============================================================
# ROUTER
# ============================================================

router = APIRouter(
    prefix="/events",
    tags=["Security Event Investigation"],
)


# ============================================================
# INGESTION PAYLOAD SCHEMA & BACKGROUND WORKER
# ============================================================

class EventBatchPayload(BaseModel):
    events: List[EventData]


def process_events_background(agent_id: str, events: List[EventData]):
    """Background task to store, correlate, and broadcast logs without blocking HTTP."""
    db: Session = SessionLocal()
    try:
        count = EventService.process_and_store_batch(db, agent_id, events)
        logger.info(f"[INGEST] Successfully processed and broadcast {count} events for '{agent_id}'")
    except Exception as e:
        logger.error(f"[INGEST FAILED] Background task error: {e}", exc_info=True)
    finally:
        db.close()


# ============================================================
# HELPER: ENRICH EVENT
# ============================================================

def format_event_with_category(event: SecurityEvent) -> Dict[str, Any]:
    """
    Convert a SecurityEvent database object into the API response dictionary
    and dynamically calculate its SOC log category.
    """
    category = LogCategoryService.get_category(
        event_id=event.event_id,
        event_type=event.event_type,
        channel=event.channel,
        source=event.source,
        message=event.raw_message or event.analysis_reason,
    )

    return {
        "id": event.id,
        "agent_id": event.agent_id,
        "channel": event.channel,
        "event_id": event.event_id,
        "record_id": event.record_id,
        "event_type": event.event_type,
        "source": event.source,
        "computer": event.computer,
        "message_data": event.message_data,
        "raw_message": event.raw_message,
        "severity": event.severity,
        "is_suspicious": event.is_suspicious,
        "analysis_reason": event.analysis_reason,
        "event_timestamp": event.event_timestamp,
        "timestamp": event.event_timestamp,
        "mitre_tactic": event.mitre_tactic,
        "mitre_technique_id": event.mitre_technique_id,
        "mitre_technique_name": event.mitre_technique_name,
        "category": category,
        "received_at": event.received_at,
    }


# ============================================================
# INGESTION ENDPOINTS (POST / and POST /ingest)
# ============================================================

@router.post(
    "/",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Ingest Security Events Batch",
)
@router.post(
    "/ingest",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Ingest Security Events Batch (Alias)",
)
def ingest_events(
    payload: Union[List[EventData], EventBatchPayload],
    background_tasks: BackgroundTasks,
    x_agent_id: str = Header(default="AGT-DEFAULT", alias="X-Agent-ID"),
    db: Session = Depends(get_db),
):
    """
    Ingest Windows/Linux Event logs asynchronously.
    Supports either direct list of events or wrapped dictionary {"events": [...]}.
    """
    if isinstance(payload, EventBatchPayload):
        event_list = payload.events
    else:
        event_list = payload

    if not event_list:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Empty event batch received.",
        )

    background_tasks.add_task(process_events_background, x_agent_id, event_list)

    return {
        "status": "queued",
        "batch_size": len(event_list),
        "message": f"Successfully queued {len(event_list)} events for processing.",
    }


# ============================================================
# LIST / SEARCH / FILTER SECURITY EVENTS
# ============================================================

@router.get(
    "/",
    response_model=SecurityEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="List and Filter Security Events",
    description=(
        "Retrieve security events with pagination, keyword search, host, agent, "
        "category, severity, Event ID, event type, source, suspicious status, "
        "MITRE technique, MITRE tactic and time-range filters."
    ),
)
def get_security_events(
    skip: int = Query(default=0, ge=0, description="Number of records to skip."),
    limit: int = Query(default=100, ge=1, le=500, description="Maximum number of records to return."),
    search: Optional[str] = Query(default=None, description="Search across text fields."),
    agent_id: Optional[str] = Query(default=None, description="Filter by Agent ID."),
    computer: Optional[str] = Query(default=None, description="Filter by hostname/computer."),
    severity: Optional[str] = Query(default=None, description="Filter by severity."),
    event_id: Optional[int] = Query(default=None, description="Filter by Event ID."),
    event_type: Optional[str] = Query(default=None, description="Filter by event type."),
    source: Optional[str] = Query(default=None, description="Filter by provider."),
    is_suspicious: Optional[bool] = Query(default=None, description="Filter suspicious status."),
    category: Optional[str] = Query(default=None, description="Filter by SOC log category."),
    mitre_technique_id: Optional[str] = Query(default=None, description="Filter by MITRE technique ID."),
    mitre_tactic: Optional[str] = Query(default=None, description="Filter by MITRE tactic."),
    start_time: Optional[datetime] = Query(default=None, description="Filter start timestamp."),
    end_time: Optional[datetime] = Query(default=None, description="Filter end timestamp."),
    db: Session = Depends(get_db),
):
    allowed_severities = {"info", "low", "medium", "high", "critical"}
    if severity:
        severity = severity.lower().strip()
        if severity not in allowed_severities:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid severity. Allowed values: info, low, medium, high, critical.",
            )

    if start_time and end_time and start_time > end_time:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_time cannot be greater than end_time.",
        )

    query = db.query(SecurityEvent)

    if agent_id:
        query = query.filter(SecurityEvent.agent_id == agent_id.strip())
    if computer:
        query = query.filter(SecurityEvent.computer.ilike(f"%{computer.strip()}%"))
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if event_id is not None:
        query = query.filter(SecurityEvent.event_id == event_id)
    if event_type:
        query = query.filter(SecurityEvent.event_type.ilike(f"%{event_type.strip()}%"))
    if source:
        query = query.filter(SecurityEvent.source.ilike(f"%{source.strip()}%"))
    if is_suspicious is not None:
        query = query.filter(SecurityEvent.is_suspicious == is_suspicious)
    if mitre_technique_id:
        query = query.filter(SecurityEvent.mitre_technique_id == mitre_technique_id.strip())
    if mitre_tactic:
        query = query.filter(SecurityEvent.mitre_tactic.ilike(f"%{mitre_tactic.strip()}%"))
    if start_time:
        query = query.filter(SecurityEvent.event_timestamp >= start_time)
    if end_time:
        query = query.filter(SecurityEvent.event_timestamp <= end_time)

    if search:
        search_value = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityEvent.computer.ilike(search_value),
                SecurityEvent.source.ilike(search_value),
                SecurityEvent.event_type.ilike(search_value),
                SecurityEvent.analysis_reason.ilike(search_value),
                SecurityEvent.raw_message.ilike(search_value),
                SecurityEvent.mitre_technique_id.ilike(search_value),
                SecurityEvent.mitre_technique_name.ilike(search_value),
            )
        )

    events = query.order_by(desc(SecurityEvent.event_timestamp)).all()
    event_results = [format_event_with_category(event) for event in events]

    if category:
        requested_category = category.strip().lower()
        event_results = [
            ev for ev in event_results
            if ev.get("category") and ev["category"].lower() == requested_category
        ]

    total_count = len(event_results)
    paginated_events = event_results[skip : skip + limit]

    return SecurityEventListResponse(
        total=total_count,
        events=paginated_events,
    )


# ============================================================
# SECURITY ALERT EVENTS
# ============================================================

@router.get(
    "/alerts",
    response_model=SecurityEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="List Suspicious Security Events",
    description="Return suspicious, high severity, or critical security events.",
)
def get_security_alert_events(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    agent_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent).filter(
        or_(
            SecurityEvent.is_suspicious == True,
            SecurityEvent.severity.in_(["high", "critical"]),
        )
    )

    if agent_id:
        query = query.filter(SecurityEvent.agent_id == agent_id)

    total_count = query.count()
    events = (
        query
        .order_by(desc(SecurityEvent.event_timestamp))
        .offset(skip)
        .limit(limit)
        .all()
    )

    event_results = [format_event_with_category(event) for event in events]

    return SecurityEventListResponse(
        total=total_count,
        events=event_results,
    )


# ============================================================
# GET SINGLE SECURITY EVENT
# ============================================================

@router.get(
    "/{event_db_id}",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Security Event Details",
    description="Retrieve complete information about one security event.",
)
def get_security_event(
    event_db_id: int,
    db: Session = Depends(get_db),
):
    event = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id == event_db_id)
        .first()
    )

    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security event with ID {event_db_id} was not found.",
        )

    return format_event_with_category(event)