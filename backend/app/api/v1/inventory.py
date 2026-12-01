"""GCP inventory API routes for v1."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query

from app.core.config import Settings, get_settings
from app.core.exceptions import GCPInventoryError
from app.schemas.inventory import InventoryResponse
from app.services.gcp_inventory_service import collect_project_inventory
from app.services.settings_service import record_scan_execution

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
    try:
        result = collect_project_inventory(settings=settings, asset_types=asset_types)
        record_scan_execution(
            "gcp_inventory",
            status="succeeded",
            timestamp=result.collection_timestamp,
            detail=f"Collected {result.total_resource_count} resource(s)",
        )
        return result
    except GCPInventoryError as exc:
        record_scan_execution("gcp_inventory", status="failed", detail=exc.detail)
        raise
