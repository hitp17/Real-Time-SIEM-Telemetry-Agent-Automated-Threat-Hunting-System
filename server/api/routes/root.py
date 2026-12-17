from fastapi import APIRouter

router = APIRouter()


@router.get("/", tags=["Root"])
async def root():
    return {
        "project": "AI SOC Analyst",
        "version": "1.0.0",
        "status": "Running",
        "message": "Welcome to AI SOC Analyst API"
    }