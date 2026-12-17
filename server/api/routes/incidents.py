from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List

from server.database.session import get_db
from server.database.models.incident import Incident
from server.services.incident_service import incident_service

router = APIRouter(prefix="/incidents", tags=["Incident Management"])

@router.get("/")
def list_incidents(limit: int = Query(default=20, le=100), db: Session = Depends(get_db)):
    incidents = (
        db.query(Incident)
        .order_by(Incident.updated_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": inc.id,
            "title": inc.title,
            "host": inc.host,
            "status": inc.status,
            "severity": inc.severity,
            "risk_score": inc.risk_score,
            "alerts_count": len(inc.alerts),
            "attack_path": inc.attack_path,
            "updated_at": inc.updated_at.isoformat()
        }
        for inc in incidents
    ]

@router.get("/{incident_id}/timeline")
def get_incident_timeline(incident_id: int, db: Session = Depends(get_db)):
    try:
        return incident_service.get_incident_forensic_timeline(db, incident_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))