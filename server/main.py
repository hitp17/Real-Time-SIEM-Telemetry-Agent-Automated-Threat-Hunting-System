from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

from server import api
from server.api.router import api_router
from server.api.routes.incidents import router as incidents_router
from server.api.routes.ai_analyst import router as ai_router
    
from server.api.routes.soar import router as soar_router
from server.api.routes.events import router as events_router
from server.api.routes.ws import router as ws_router


app = FastAPI(
    title="AI-SOC-Analyst API",
    description="Automated AI Security Operations Center & Endpoint Telemetry Ingestion",
    version="1.0.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(incidents_router, prefix="/api/v1")
app.include_router(ai_router, prefix="/api/v1")
app.include_router(soar_router, prefix="/api/v1")
app.include_router(events_router, prefix="/api/v1")
app.include_router(ws_router, prefix="/api/v1")


app.include_router(
    api_router,
    prefix="/api/v1"
)


dashboard_dir = Path(__file__).parent / "dashboard"

if dashboard_dir.exists():

    app.mount(
        "/dashboard",
        StaticFiles(
            directory=str(dashboard_dir),
            html=True
        ),
        name="dashboard"
    )


@app.get("/")
def root():

    return {
        "message":
        "AI-SOC Analyst API is online and monitoring."
    }