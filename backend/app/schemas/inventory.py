"""Pydantic schemas for normalized GCP Cloud Asset Inventory responses."""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


class InventoryResource(BaseModel):
    """Normalized representation of a single GCP cloud resource."""

    name: str = Field(..., description="Full Cloud Asset Inventory resource name")
    display_name: Optional[str] = Field(
        default=None, description="Human-readable resource name when available"
    )
    asset_type: str = Field(..., description="GCP Cloud Asset type identifier")
    location: Optional[str] = Field(
        default=None, description="GCP region, zone, or global location"
    )
    state: Optional[str] = Field(
        default=None, description="Resource lifecycle state when available"
    )
    project: Optional[str] = Field(
        default=None, description="Owning GCP project identifier"
    )


class InventoryResponse(BaseModel):
    """Response model for the GET /api/v1/inventory endpoint."""

    project_id: str = Field(..., description="Target GCP project ID")
    mode: str = Field(..., description="Inventory collection mode (real or mock)")
    collection_timestamp: datetime = Field(
        ..., description="UTC timestamp when inventory collection completed"
    )
    cache_status: str = Field(
        default="miss",
        description="Cache status for this response ('hit', 'miss', or 'bypassed')",
    )
    cache_ttl_seconds: Optional[int] = Field(
        default=None,
        description="Configured inventory cache TTL in seconds",
    )
    total_resource_count: int = Field(
        ..., description="Total number of normalized resources returned"
    )
    resource_types: List[str] = Field(
        default_factory=list,
        description="Sorted unique list of GCP asset types discovered",
    )
    resource_names: List[str] = Field(
        default_factory=list,
        description="List of normalized resource names discovered",
    )
    locations: List[str] = Field(
        default_factory=list,
        description="Sorted unique list of resource locations discovered",
    )
    resources: List[InventoryResource] = Field(
        default_factory=list,
        description="Normalized resource records with state where available",
    )
