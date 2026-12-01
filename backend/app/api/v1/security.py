"""Security findings API routes for v1."""

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.security import SecurityScanResponse
from app.services.security_scan_service import run_security_scan

router = APIRouter(prefix="/security", tags=["Security"])


@router.get(
    "/findings",
    response_model=SecurityScanResponse,
    summary="Evaluate read-only GCP resources and IAM policies for security misconfigurations",
)
def read_security_findings(
    settings: Settings = Depends(get_settings),
) -> SecurityScanResponse:
    """Run Phase 3 deterministic security misconfiguration rules on live or mock inventory."""
    return run_security_scan(settings=settings)
