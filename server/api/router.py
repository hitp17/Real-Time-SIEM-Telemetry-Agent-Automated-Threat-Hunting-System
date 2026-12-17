from fastapi import APIRouter

from server.api.routes import (
    agent,
    alerts,
    dashboard,
    health,
    events,
    heartbeat,
    root,
    security_events,  # Use security_events instead of events
    system_info,
    ws,
)

api_router = APIRouter()
api_router.include_router(root.router)
api_router.include_router(health.router)
api_router.include_router(agent.router)
api_router.include_router(alerts.router)
api_router.include_router(dashboard.router)
api_router.include_router(heartbeat.router)
api_router.include_router(system_info.router)
api_router.include_router(ws.router)
api_router.include_router(events.router, prefix="") # Exposes /api/v1/ingest
# Mount security_events router (which contains POST /ingest and GET /)
api_router.include_router(security_events.router)