"""System information API routes for v1."""

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.system import SystemInfoResponse
from app.services.system_service import get_system_info

router = APIRouter(prefix="/system", tags=["System"])


@router.get(
    "/info",
    response_model=SystemInfoResponse,
    summary="Get system information and module status",
)
def read_system_info(
    settings: Settings = Depends(get_settings),
) -> SystemInfoResponse:
    """Return project metadata, backend stack details, and module statuses."""
    return get_system_info(settings)
