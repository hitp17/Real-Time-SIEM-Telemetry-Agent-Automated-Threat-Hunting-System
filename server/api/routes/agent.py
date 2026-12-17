import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from server.database.session import get_db
from server.database.models.agent import Agent

router = APIRouter(prefix="/agents", tags=["Agent Management"])

# 24-Hour In-Memory Token Registry (Token -> Metadata)
ACTIVE_ENROLLMENT_TOKENS: Dict[str, Dict[str, Any]] = {}
TOKEN_LIFETIME = timedelta(days=1)


class TokenGenerateRequest(BaseModel):
    hostname: str
    os_info: Optional[str] = "Windows"


class HandshakeRequest(BaseModel):
    enrollment_token: str
    hostname: str
    os_info: Optional[str] = "Windows"
    ip_address: Optional[str] = "127.0.0.1"


class JoinStatusCheck(BaseModel):
    agent_id: str
    enrollment_token: Optional[str] = None


# 1. LIST AGENTS: Provides Live Connectivity, Ingest State, and Token Expiry
@router.get("/")
def list_agents(
    status_filter: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    query = db.query(Agent)
    if status_filter and status_filter.upper() != "ALL":
        query = query.filter(Agent.approval_status == status_filter.upper())
    
    agents = query.order_by(Agent.created_at.desc()).all()
    now = datetime.now(timezone.utc)
    
    results = []
    for a in agents:
        created = a.created_at
        if created and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)

        last_seen = getattr(a, "last_seen", None)
        if last_seen and last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)

        last_log = getattr(a, "last_log_time", None)
        if last_log and last_log.tzinfo is None:
            last_log = last_log.replace(tzinfo=timezone.utc)
            
        # 1. Connection State Rule: approved and seen within 30 seconds
        is_connected = False
        if a.approval_status == "APPROVED" and last_seen:
            diff_seen = (now - last_seen).total_seconds()
            if diff_seen <= 8:  # Seen in the last 8 seconds
                is_connected = True

        # 2. Administrative ingestion setting
        admin_ingest_allowed = getattr(a, "is_ingesting", True)
        if admin_ingest_allowed is None:
            admin_ingest_allowed = True

        # 3. Dynamic Real Telemetry State Rule
        # A node CANNOT be actively logging if it is Disconnected or if admin paused collection
        is_actively_logging = False
        if is_connected and admin_ingest_allowed and last_log:
            diff_log = (now - last_log).total_seconds()
            if diff_log <= 25:  # Log received in the last 25 seconds
                is_actively_logging = True

        # Expiration calculation
        is_expired = False
        remaining_str = "N/A"
        if created:
            expires_at = created + TOKEN_LIFETIME
            diff = expires_at - now
            if diff.total_seconds() <= 0:
                is_expired = True
                remaining_str = "Expired"
            else:
                hrs = int(diff.total_seconds() // 3600)
                mins = int((diff.total_seconds() % 3600) // 60)
                remaining_str = f"{hrs}h {mins}m left"
        
        results.append({
            "agent_id": a.agent_id,
            "hostname": a.hostname,
            "ip_address": a.ip_address or "127.0.0.1",
            "os_info": getattr(a, "os_info", "Windows"),
            "enrollment_token": a.enrollment_token,
            "approval_status": a.approval_status,
            "is_connected": is_connected,
            "is_ingesting": admin_ingest_allowed,
            "is_actively_logging": is_actively_logging,
            "last_seen": last_seen.isoformat() if last_seen else None,
            "last_log_time": last_log.isoformat() if last_log else None,
            "is_expired": is_expired,
            "time_remaining": remaining_str,
            "created_at": created.isoformat() if created else None
        })
        
    return results


# 2. GENERATE TOKEN: Admin Creates 24-Hour Token (In-memory, not in DB yet)
@router.post("/generate-token")
def generate_enrollment_token(payload: TokenGenerateRequest):
    token = f"ENROLL-{uuid.uuid4().hex[:12].upper()}"
    now = datetime.now(timezone.utc)
    
    ACTIVE_ENROLLMENT_TOKENS[token] = {
        "hostname": payload.hostname,
        "os_info": payload.os_info or "Windows",
        "created_at": now,
        "expires_at": now + TOKEN_LIFETIME,
        "claimed": False
    }
    
    return {
        "success": True,
        "enrollment_token": token,
        "hostname": payload.hostname,
        "expires_in_hours": 24,
        "message": "Token generated. Run the agent script on the remote laptop with this token."
    }


# 3. REQUEST JOIN: Client Node Sends Initial Handshake (Creates PENDING DB Row)
# 2. CLIENT ACTION: Laptop 2 sends handshake (Creates the agent row as PENDING)
# Path: POST /api/v1/agents/request-join
@router.post("/request-join")
def request_join(payload: HandshakeRequest, db: Session = Depends(get_db)):
    token = payload.enrollment_token.strip()
    
    if token not in ACTIVE_ENROLLMENT_TOKENS:
        raise HTTPException(status_code=400, detail="Invalid or unrecognized enrollment token.")
    
    token_meta = ACTIVE_ENROLLMENT_TOKENS[token]
    now = datetime.now(timezone.utc)
    
    if now > token_meta["expires_at"]:
        raise HTTPException(status_code=400, detail="Enrollment token has expired (24h limit reached).")
        
    existing_agent = db.query(Agent).filter(Agent.enrollment_token == token).first()
    if existing_agent:
        return {"agent_id": existing_agent.agent_id, "approval_status": existing_agent.approval_status}
        
    agent_id = f"AGT-{uuid.uuid4().hex[:10].upper()}"
    new_agent = Agent(
        agent_id=agent_id,
        hostname=payload.hostname,
        ip_address=payload.ip_address or "127.0.0.1",
        os_info=payload.os_info or "Windows",
        enrollment_token=token,
        approval_status="PENDING",
        api_key=None,
        api_key_hash=f"PENDING-{token}",
        status="Offline",
        is_active=True,
        agent_version="2.5.0-enterprise",
        created_at=now
    )
    
    # Safely assign is_ingesting attribute
    setattr(new_agent, "is_ingesting", True)
    
    try:
        db.add(new_agent)
        db.commit()
        db.refresh(new_agent)
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Database commit error: {str(e)}")
    
    token_meta["claimed"] = True
    return {"agent_id": agent_id, "approval_status": "PENDING"}


# Bidirectional management check: informs agent of its collection state
@router.post("/check-status")
@router.post("/check-status/")
def check_status(payload: JoinStatusCheck, db: Session = Depends(get_db)):
    agent = db.query(Agent).filter(Agent.agent_id == payload.agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
        
    is_ingesting = getattr(agent, "is_ingesting", True)
    if is_ingesting is None:
        is_ingesting = True

    return {
        "agent_id": agent.agent_id,
        "approval_status": agent.approval_status,
        "api_key": agent.api_key if agent.approval_status == "APPROVED" else None,
        "is_ingesting": is_ingesting
    }


# Start / Resume Log Collection (Idempotent)
@router.post("/{agent_id}/start-ingestion")
@router.post("/{agent_id}/resume-ingestion")
def start_ingestion(agent_id: str, db: Session = Depends(get_db)):
    agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    
    agent.is_ingesting = True
    db.commit()
    return {
        "success": True, 
        "agent_id": agent_id, 
        "is_ingesting": True, 
        "collection_status": "Running",
        "message": "Log collection instructed to start."
    }


# Stop / Pause Log Collection (Idempotent, maintains connection)
@router.post("/{agent_id}/stop-ingestion")
@router.post("/{agent_id}/pause-ingestion")
def stop_ingestion(agent_id: str, db: Session = Depends(get_db)):
    agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    
    agent.is_ingesting = False
    db.commit()
    return {
        "success": True, 
        "agent_id": agent_id, 
        "is_ingesting": False, 
        "collection_status": "Stopped",
        "message": "Log collection instructed to pause. Connection maintained."
    }


# 6. ADMIN APPROVE & REJECT
@router.post("/{agent_id}/approve")
def approve_agent(agent_id: str, db: Session = Depends(get_db)):
    agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
        
    agent.approval_status = "APPROVED"
    agent.api_key = f"KEY-{uuid.uuid4().hex.upper()}"
    agent.status = "Online"
    agent.approved_at = datetime.now(timezone.utc)
    db.commit()
    
    return {"success": True, "status": "APPROVED", "agent_id": agent.agent_id}


@router.post("/{agent_id}/reject")
def reject_agent(agent_id: str, db: Session = Depends(get_db)):
    agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
        
    agent.approval_status = "REJECTED"
    agent.status = "Offline"
    db.commit()
    
    return {"success": True, "status": "REJECTED", "agent_id": agent.agent_id}

# Instant Disconnect Endpoint (Notified immediately upon client agent shutdown)
@router.post("/{agent_id}/disconnect")
def disconnect_agent(agent_id: str, db: Session = Depends(get_db)):
    agent = db.query(Agent).filter(Agent.agent_id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
        
    # Set status to Offline and roll back last_seen so dashboard reflects Disconnected instantly
    agent.status = "Offline"
    agent.last_seen = datetime.now(timezone.utc) - timedelta(minutes=5)
    db.commit()
    
    return {"success": True, "agent_id": agent_id, "status": "Offline"}