"""GCP inventory API routes for v1."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query

from app.core.config import Settings, get_settings
from app.core.exceptions import GCPInventoryError
from app.schemas.inventory import InventoryResponse
from app.services.gcp_inventory_service import collect_project_inventory
from app.services.settings_service import record_scan_execution
from app.services.snapshot_comparison_service import (
    persist_inventory_scan,
    record_failed_scan_run,
)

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
    refresh: bool = Query(
        default=False,
        description="Bypass the shared in-memory inventory cache and collect a fresh snapshot",
    ),
    settings: Settings = Depends(get_settings),
) -> InventoryResponse:
    """Retrieve and normalize GCP resources for the configured project."""
    try:
        result = collect_project_inventory(
            settings=settings,
            asset_types=asset_types,
            refresh=refresh,
        )
        if result.cache_status in {"miss", "bypassed"}:
            persist_inventory_scan(
                settings=settings,
                inventory=result,
                is_complete_scan=True,
                asset_types=asset_types,
            )
        record_scan_execution(
            "gcp_inventory",
            status="succeeded",
            timestamp=result.collection_timestamp,
            detail=f"Collected {result.total_resource_count} resource(s)",
        )
        return result
    except GCPInventoryError as exc:
        record_scan_execution("gcp_inventory", status="failed", detail=exc.detail)
        if exc.error_code not in {"database_error", "database_not_configured"}:
            try:
                record_failed_scan_run(
                    settings=settings,
                    project_id=settings.gcp_project_id,
                    scan_type="inventory",
                    scan_mode=settings.gcp_inventory_mode,
                    error_message=exc.detail,
                )
            except GCPInventoryError:
                pass
        raise
