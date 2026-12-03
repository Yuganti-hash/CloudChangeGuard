"""System metadata and health service functions."""

import sys

import fastapi
import networkx

from app.core.config import Settings
from app.db.session import check_database_health, is_database_configured
from app.schemas.system import (
    HealthResponse,
    ModuleInfo,
    RootResponse,
    SystemInfoResponse,
)


def get_root_info(settings: Settings) -> RootResponse:
    """Return high-level project status and API version."""
    return RootResponse(
        project_name=settings.app_name,
        status="running",
        api_version=settings.app_version,
    )


def get_health_status(settings: Settings) -> HealthResponse:
    """Return backend service health status and optional PostgreSQL connectivity check."""
    db_health = check_database_health(settings) if is_database_configured(settings) else None
    overall = "healthy" if (db_health is None or db_health.get("connected")) else "degraded"
    return HealthResponse(
        status=overall,
        service=settings.service_name,
        database=db_health,
    )


def get_system_info(settings: Settings) -> SystemInfoResponse:
    """Return backend stack, current phase, and module roadmap status."""
    python_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    backend_tech = (
        f"Python {python_version} / FastAPI {fastapi.__version__} / "
        f"NetworkX {networkx.__version__}"
    )

    modules = [
        ModuleInfo(
            name="Core API & Health Foundation",
            status="active",
            phase="Phase 1",
            description="FastAPI service, configuration management, CORS, and health telemetry.",
        ),
        ModuleInfo(
            name="GCP Resource Collector",
            status="planned",
            phase="Phase 2",
            description="Read-only discovery of IAM, storage, compute, and VPC configurations.",
        ),
        ModuleInfo(
            name="Terraform Plan Parser",
            status="planned",
            phase="Phase 3",
            description="Parses Terraform JSON plans to model proposed infrastructure changes.",
        ),
        ModuleInfo(
            name="State Diff & Misconfiguration Engine",
            status="planned",
            phase="Phase 4",
            description="Compares baseline vs. proposed states to flag risky cloud changes.",
        ),
        ModuleInfo(
            name="Attack-Path Graph & Risk Scoring",
            status="planned",
            phase="Phase 5",
            description="NetworkX graph modeling for privilege escalation and exposure paths.",
        ),
        ModuleInfo(
            name="CI/CD Deployment Gate",
            status="planned",
            phase="Phase 6",
            description="GitHub Actions integration to block high-risk infrastructure merges.",
        ),
    ]

    return SystemInfoResponse(
        project_name=settings.app_name,
        backend_technology=backend_tech,
        project_phase=settings.project_phase,
        available_modules=modules,
    )
