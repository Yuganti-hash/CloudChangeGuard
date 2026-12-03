"""Security scan orchestration service for Phase 3 misconfiguration detection."""

from datetime import datetime, timezone
from typing import Iterable, List, Tuple

from app.core.config import Settings
from app.schemas.security import (
    FindingSeverity,
    FindingStatus,
    SecurityCollectionSnapshot,
    SecurityFinding,
    SecurityScanResponse,
    SeverityCounts,
)
from app.services.gcp_inventory_service import collect_security_snapshot
from app.services.security_rules import RuleDefinition, SECURITY_RULE_REGISTRY

SEVERITY_SORT_ORDER = {
    FindingSeverity.CRITICAL: 0,
    FindingSeverity.HIGH: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 4,
}


def evaluate_security_snapshot(
    snapshot: SecurityCollectionSnapshot,
    rules: Iterable[RuleDefinition] = SECURITY_RULE_REGISTRY,
) -> SecurityScanResponse:
    """Run deterministic security detection rules against a collected snapshot."""
    findings: List[SecurityFinding] = []
    for rule in rules:
        findings.extend(rule.evaluator(snapshot))

    findings.sort(
        key=lambda item: (
            0 if item.status == FindingStatus.CONFIRMED else 1,
            SEVERITY_SORT_ORDER.get(item.severity, 99),
            item.rule_id,
            item.affected_resource,
        )
    )

    counts = {sev.value: 0 for sev in FindingSeverity}
    confirmed_count = 0
    insufficient_count = 0

    for finding in findings:
        counts[finding.severity.value] += 1
        if finding.status == FindingStatus.CONFIRMED:
            confirmed_count += 1
        else:
            insufficient_count += 1

    return SecurityScanResponse(
        project_id=snapshot.project_id,
        mode=snapshot.mode,
        scan_timestamp=datetime.now(timezone.utc),
        collection_timestamp=snapshot.collection_timestamp,
        cache_status=snapshot.cache_status,
        resources_scanned=len(snapshot.resources),
        iam_policies_scanned=len(snapshot.iam_policies),
        confirmed_finding_count=confirmed_count,
        insufficient_data_count=insufficient_count,
        severity_counts=SeverityCounts(**counts),
        permission_gaps=snapshot.permission_gaps,
        findings=findings,
    )


def run_security_scan(settings: Settings, refresh: bool = False) -> SecurityScanResponse:
    """Collect read-only GCP snapshot, evaluate security rules, and persist to PostgreSQL."""
    snapshot = collect_security_snapshot(settings=settings, refresh=refresh)
    result = evaluate_security_snapshot(snapshot=snapshot)
    if snapshot.cache_status in {"miss", "bypassed"}:
        from app.services.snapshot_comparison_service import persist_security_snapshot_scan

        persist_security_snapshot_scan(
            settings=settings,
            snapshot=snapshot,
            scan_response=result,
            is_complete_scan=True,
        )
    return result
