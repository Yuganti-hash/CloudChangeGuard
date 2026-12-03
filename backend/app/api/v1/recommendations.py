"""Recommendations & Remediation Centre API routes for v1."""

from fastapi import APIRouter, Depends, Query

from app.core.config import Settings, get_settings
from app.schemas.recommendations import RecommendationsResponse
from app.services.remediation_service import get_recommendations

router = APIRouter(tags=["Recommendations"])


@router.get(
    "/recommendations",
    response_model=RecommendationsResponse,
    summary="Generate actionable remediation guidance from live or configured security findings",
)
def read_recommendations(
    refresh: bool = Query(
        default=False,
        description="Bypass the shared in-memory snapshot cache and collect fresh GCP data",
    ),
    settings: Settings = Depends(get_settings),
) -> RecommendationsResponse:
    """Evaluate current security findings and return mapped remediation guidance."""
    return get_recommendations(settings=settings, refresh=refresh)
