"""GCP inventory API routes for v1."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query

from app.core.config import Settings, get_settings
from app.schemas.inventory import InventoryResponse
from app.services.gcp_inventory_service import collect_project_inventory

router = APIRouter(tags=["Inventory"])


@router.get(
    "/inventory",
    response_model=InventoryResponse,
    summary="Collect normalized GCP Cloud Asset Inventory resources",
)
def read_inventory(
    asset_types: Optional[List[str]] = Query(
        default=None,
        description="Optional list of Cloud Asset Inventory asset types to filter by",
    ),
    settings: Settings = Depends(get_settings),
) -> InventoryResponse:
    """Retrieve and normalize GCP resources for the configured project."""
    return collect_project_inventory(settings=settings, asset_types=asset_types)
