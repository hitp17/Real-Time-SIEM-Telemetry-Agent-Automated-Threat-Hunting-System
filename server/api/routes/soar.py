from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import List, Optional

from server.database.session import get_db
from server.database.models.soar_action import SoarActionRecord
from server.services.soar_dispatcher import soar_dispatcher

router = APIRouter(prefix="/soar", tags=["SOAR Automation"])


class ManualActionRequest(BaseModel):
    action_type: str
    target: str
    host: str
    alert_id: Optional[int] = None


# 36. SOAR Action History Endpoint
@router.get("/history")
def get_soar_history(
    limit: int = Query(default=25, le=100),
    host: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """
    Returns chronological history of all automated and manual SOAR containment actions.
    """
    query = db.query(SoarActionRecord)
    if host:
        query = query.filter(SoarActionRecord.host == host)

    records = query.order_by(SoarActionRecord.executed_at.desc()).limit(limit).all()

    return [
        {
            "id": r.id,
            "action": r.action_type,
            "time": r.executed_at.isoformat() if r.executed_at else "",
            "alert_id": r.alert_id,
            "host": r.host,
            "target": r.target,
            "mode": r.execution_mode,
            "status": r.status,
            "result": r.result_details,
        }
        for r in records
    ]


# Manual Playbook Execution Trigger (from SOC Analyst UI)
@router.post("/execute")
def trigger_manual_action(payload: ManualActionRequest, db: Session = Depends(get_db)):
    record = SoarActionRecord(
        action_type=payload.action_type,
        target=payload.target,
        host=payload.host,
        alert_id=payload.alert_id,
        status="SUCCESS",
        execution_mode="SIMULATION" if soar_dispatcher.simulation_mode else "LIVE",
        result_details=f"[MANUAL] Triggered by SOC Analyst for target '{payload.target}' on host '{payload.host}'.",
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return {"status": "success", "action_id": record.id, "result": record.result_details}
        