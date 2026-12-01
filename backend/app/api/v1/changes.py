"""Predictive change analysis API routes for v1."""

import json
from typing import Any, Dict

from fastapi import APIRouter, Depends, Request, status
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.exceptions import GCPInventoryError
from app.schemas.change_analysis import (
    ChangeAnalysisRequest,
    ChangeAnalysisResponse,
)
from app.services.change_analysis_service import (
    analyze_terraform_plan,
    get_analysis_by_id,
    get_latest_analysis,
)
from app.services.settings_service import (
    get_effective_settings,
    record_scan_execution,
)

router = APIRouter(prefix="/changes", tags=["Change Analysis"])


@router.post(
    "/analyze",
    response_model=ChangeAnalysisResponse,
    summary="Analyze a Terraform JSON plan for security findings, attack paths, and policy gate decision",
)
async def analyze_change_plan(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ChangeAnalysisResponse:
    """Validate payload size/format and run Phase 5 predictive change analysis."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > settings.max_terraform_plan_bytes:
                raise GCPInventoryError(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    error_code="terraform_plan_too_large",
                    detail=(
                        f"Request exceeds maximum allowed plan size of "
                        f"{settings.max_terraform_plan_bytes} bytes."
                    ),
                )
        except ValueError:
            pass

    raw_body = await request.body()
    if len(raw_body) > settings.max_terraform_plan_bytes:
        raise GCPInventoryError(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            error_code="terraform_plan_too_large",
            detail=(
                f"Request body ({len(raw_body)} bytes) exceeds maximum allowed "
                f"{settings.max_terraform_plan_bytes} bytes."
            ),
        )

    try:
        raw_json: Dict[str, Any] = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GCPInventoryError(
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="invalid_json_payload",
            detail=f"Invalid UTF-8 JSON payload: {exc}",
        ) from exc

    try:
        parsed_request = ChangeAnalysisRequest.model_validate(raw_json)
    except ValidationError as exc:
        raise GCPInventoryError(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            error_code="validation_error",
            detail=str(exc.errors()),
        ) from exc

    effective_settings = get_effective_settings(settings)
    try:
        result = analyze_terraform_plan(
            plan=parsed_request.plan,
            settings=effective_settings,
            baseline_mode=parsed_request.baseline_mode,
        )
        record_scan_execution(
            "change_analysis",
            status="succeeded",
            timestamp=result.analysis_timestamp,
            detail=f"Decision: {result.policy_decision.decision.value} ({len(result.resource_changes)} change(s))",
        )
        return result
    except GCPInventoryError as exc:
        record_scan_execution("change_analysis", status="failed", detail=exc.detail)
        raise


@router.get(
    "/latest",
    response_model=ChangeAnalysisResponse,
    summary="Retrieve the most recent in-memory Terraform change analysis",
)
def read_latest_change_analysis() -> ChangeAnalysisResponse:
    """Return the latest stored change analysis result."""
    latest = get_latest_analysis()
    if latest is None:
        raise GCPInventoryError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="analysis_not_found",
            detail="No Terraform change analysis has been run yet.",
        )
    return latest


@router.get(
    "/{analysis_id}",
    response_model=ChangeAnalysisResponse,
    summary="Retrieve a specific in-memory Terraform change analysis by ID",
)
def read_change_analysis_by_id(analysis_id: str) -> ChangeAnalysisResponse:
    """Return a previously stored change analysis by its ID."""
    result = get_analysis_by_id(analysis_id)
    if result is None:
        raise GCPInventoryError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="analysis_not_found",
            detail=f"Change analysis '{analysis_id}' was not found.",
        )
    return result
