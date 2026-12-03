"""Schemas for root, health, and system information endpoints."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class RootResponse(BaseModel):
    """Response model for the root endpoint."""

    project_name: str = Field(..., description="Name of the application")
    status: str = Field(..., description="Current application operational status")
    api_version: str = Field(..., description="Current API version")


class HealthResponse(BaseModel):
    """Response model for the health check endpoint."""

    status: str = Field(..., description="Backend health status")
    service: str = Field(..., description="Name of the backend service")
    database: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional PostgreSQL connectivity status when configured",
    )


class ModuleInfo(BaseModel):
    """Metadata describing a platform module and its phase readiness."""

    name: str
    status: str
    phase: str
    description: str


class SystemInfoResponse(BaseModel):
    """Response model for the system information endpoint."""

    project_name: str
    backend_technology: str
    project_phase: str
    available_modules: List[ModuleInfo]
