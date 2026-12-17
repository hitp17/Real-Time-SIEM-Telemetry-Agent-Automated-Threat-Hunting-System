from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from server.database.session import get_db
from server.services.ai_analyst import ai_analyst

router = APIRouter(prefix="/ai", tags=["AI SOC Analyst"])


class QueryRequest(BaseModel):
    query: str


@router.get("/alert/{alert_id}/explain")
def explain_alert(alert_id: int, db: Session = Depends(get_db)):
    try:
        return ai_analyst.explain_alert(db, alert_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/incident/{incident_id}/investigate")
def investigate_incident(incident_id: int, db: Session = Depends(get_db)):
    try:
        return ai_analyst.investigate_incident(db, incident_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/chat")
def natural_language_query(payload: QueryRequest, db: Session = Depends(get_db)):
    return ai_analyst.process_nl_query(db, payload.query)