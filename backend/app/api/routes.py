"""Top-level API route registration."""

from fastapi import APIRouter, Depends

from app.api.v1 import changes as v1_changes
from app.api.v1 import events as v1_events
from app.api.v1 import inventory as v1_inventory
from app.api.v1 import recommendations as v1_recommendations
from app.api.v1 import scans as v1_scans
from app.api.v1 import security as v1_security
from app.api.v1 import settings as v1_settings
from app.api.v1 import system as v1_system
from app.core.config import Settings, get_settings
from app.schemas.system import HealthResponse, RootResponse
from app.services.system_service import get_health_status, get_root_info

root_router = APIRouter(tags=["Foundation"])


@root_router.get(
    "/",
    response_model=RootResponse,
    summary="Application root",
)
def read_root(settings: Settings = Depends(get_settings)) -> RootResponse:
    """Return project name, status, and API version."""
    return get_root_info(settings)


@root_router.get(
    "/health",
    response_model=HealthResponse,
    summary="Backend health check",
)
def read_health(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return backend health status and service name."""
    return get_health_status(settings)


def build_v1_router() -> APIRouter:
    """Assemble version 1 API routes."""
    v1_router = APIRouter()
    v1_router.include_router(v1_system.router)
    v1_router.include_router(v1_inventory.router)
    v1_router.include_router(v1_security.router)
    v1_router.include_router(v1_changes.router)
    v1_router.include_router(v1_events.router)
    v1_router.include_router(v1_scans.router)
    v1_router.include_router(v1_recommendations.router)
    v1_router.include_router(v1_settings.router)
    return v1_router
