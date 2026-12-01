"""Security findings API routes for v1."""

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.core.exceptions import GCPInventoryError
from app.schemas.attack_path import AttackPathResponse
from app.schemas.security import SecurityScanResponse
from app.services.attack_path_service import run_attack_path_analysis
from app.services.security_scan_service import run_security_scan
from app.services.settings_service import record_scan_execution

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
    try:
        result = run_security_scan(settings=settings)
        record_scan_execution(
            "security_findings",
            status="succeeded",
            timestamp=result.scan_timestamp,
            detail=f"{result.confirmed_finding_count} confirmed finding(s)",
        )
        return result
    except GCPInventoryError as exc:
        record_scan_execution("security_findings", status="failed", detail=exc.detail)
        raise


@router.get(
    "/attack-paths",
    response_model=AttackPathResponse,
    summary="Analyze NetworkX attack paths from read-only GCP resources and IAM policies",
)
def read_attack_paths(
    settings: Settings = Depends(get_settings),
) -> AttackPathResponse:
    """Run Phase 4 NetworkX attack-path analysis on live or mock inventory."""
    try:
        result = run_attack_path_analysis(settings=settings)
        record_scan_execution(
            "attack_paths",
            status="succeeded",
            timestamp=result.analysis_timestamp,
            detail=f"{result.classification_counts.CONFIRMED} confirmed, {result.classification_counts.POTENTIAL} potential path(s)",
        )
        return result
    except GCPInventoryError as exc:
        record_scan_execution("attack_paths", status="failed", detail=exc.detail)
        raise
