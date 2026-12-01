"""Phase 5 Predictive Change Impact, Attack-Path Diff, and Policy Decision Engine."""

from collections import OrderedDict
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from app.core.config import Settings
from app.core.exceptions import GCPInventoryError
from app.schemas.attack_path import (
    AttackPath,
    AttackPathResponse,
    PathClassification,
)
from app.schemas.change_analysis import (
    AttackPathDiff,
    BaselineMode,
    ChangeAction,
    ChangeAnalysisResponse,
    FindingDiff,
    ParsedResourceChange,
    PolicyDecision,
    PolicyDecisionLevel,
    RiskComparison,
    RiskDriver,
    TriggeredPolicy,
)
from app.schemas.security import (
    DetailedAssetResource,
    FindingSeverity,
    FindingStatus,
    IamBindingRecord,
    IamPolicyRecord,
    SecurityCollectionSnapshot,
    SecurityFinding,
)
from app.services.attack_path_service import analyze_attack_paths
from app.services.gcp_inventory_service import collect_security_snapshot
from app.services.security_scan_service import evaluate_security_snapshot
from app.services.terraform_plan_parser import (
    SECURITY_RELEVANT_UNKNOWN_KEYS,
    ParsedTerraformPlan,
    extract_terraform_iam_deltas,
    map_terraform_config_to_detailed_asset,
    parse_terraform_plan_json,
)

FINDING_RISK_WEIGHTS = {
    FindingSeverity.CRITICAL: 25,
    FindingSeverity.HIGH: 15,
    FindingSeverity.MEDIUM: 8,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 0,
}

CLASSIFICATION_SEVERITY_ORDER = {
    PathClassification.INCOMPLETE: 0,
    PathClassification.POTENTIAL: 1,
    PathClassification.CONFIRMED: 2,
}

MAX_STORED_ANALYSES = 50
_ANALYSIS_STORE: "OrderedDict[str, ChangeAnalysisResponse]" = OrderedDict()


def _store_analysis(result: ChangeAnalysisResponse) -> None:
    _ANALYSIS_STORE[result.analysis_id] = result
    while len(_ANALYSIS_STORE) > MAX_STORED_ANALYSES:
        _ANALYSIS_STORE.popitem(last=False)


def get_latest_analysis() -> Optional[ChangeAnalysisResponse]:
    """Return the most recently stored in-memory change analysis."""
    if not _ANALYSIS_STORE:
        return None
    latest_key = next(reversed(_ANALYSIS_STORE))
    return _ANALYSIS_STORE[latest_key]


def get_analysis_by_id(analysis_id: str) -> Optional[ChangeAnalysisResponse]:
    """Return a stored change analysis by ID."""
    return _ANALYSIS_STORE.get(analysis_id)


def clear_analysis_store() -> None:
    """Clear the in-memory analysis cache (primarily for tests)."""
    _ANALYSIS_STORE.clear()


def _upsert_resource(
    resources: List[DetailedAssetResource],
    new_resource: DetailedAssetResource,
) -> None:
    for idx, existing in enumerate(resources):
        if existing.name == new_resource.name:
            resources[idx] = new_resource
            return
    resources.append(new_resource)


def _remove_resource(
    resources: List[DetailedAssetResource],
    resource_name: Optional[str],
) -> None:
    if not resource_name:
        return
    resources[:] = [res for res in resources if res.name != resource_name]


def _apply_iam_delta(
    policies: List[IamPolicyRecord],
    resource_type: str,
    tf_name: str,
    config: Dict[str, Any],
    default_project: str,
    operation: str,
    unknown_fields: Optional[List[str]] = None,
) -> None:
    """Add or remove IAM bindings/members on an IamPolicyRecord list."""
    extracted = extract_terraform_iam_deltas(
        resource_type=resource_type,
        tf_name=tf_name,
        config=config,
        default_project=default_project,
        unknown_fields=unknown_fields,
    )
    if not extracted:
        return
    target_resource, asset_type, delta_bindings = extracted

    target_policy: Optional[IamPolicyRecord] = None
    for pol in policies:
        if pol.resource == target_resource:
            target_policy = pol
            break

    if operation == "add":
        if target_policy is None:
            target_policy = IamPolicyRecord(
                resource=target_resource,
                asset_type=asset_type,
                project=f"projects/{default_project}" if default_project else None,
                bindings=[],
            )
            policies.append(target_policy)

        for delta_b in delta_bindings:
            existing_b = next(
                (b for b in target_policy.bindings if b.role == delta_b.role), None
            )
            if resource_type.endswith("_iam_binding"):
                if existing_b:
                    existing_b.members = list(delta_b.members)
                else:
                    target_policy.bindings.append(delta_b)
            else:
                if existing_b:
                    merged = set(existing_b.members) | set(delta_b.members)
                    existing_b.members = sorted(merged)
                else:
                    target_policy.bindings.append(delta_b)

    elif operation == "remove" and target_policy is not None:
        for delta_b in delta_bindings:
            existing_b = next(
                (b for b in target_policy.bindings if b.role == delta_b.role), None
            )
            if not existing_b:
                continue
            if resource_type.endswith("_iam_binding"):
                target_policy.bindings = [
                    b for b in target_policy.bindings if b.role != delta_b.role
                ]
            else:
                remaining = [m for m in existing_b.members if m not in set(delta_b.members)]
                if remaining:
                    existing_b.members = remaining
                else:
                    target_policy.bindings = [
                        b for b in target_policy.bindings if b.role != delta_b.role
                    ]


def _build_plan_only_baseline(
    parsed: ParsedTerraformPlan,
    project_id: str,
) -> SecurityCollectionSnapshot:
    """Construct a baseline snapshot strictly from Terraform prior_state and change.before."""
    resources: List[DetailedAssetResource] = []
    policies: List[IamPolicyRecord] = []

    for pr in parsed.prior_state_resources:
        res_type = pr["type"]
        tf_name = pr["name"]
        values = pr["values"]
        mapped = map_terraform_config_to_detailed_asset(
            resource_type=res_type,
            tf_name=tf_name,
            config=values,
            default_project=project_id,
        )
        if mapped:
            _upsert_resource(resources, mapped)
        else:
            _apply_iam_delta(
                policies=policies,
                resource_type=res_type,
                tf_name=tf_name,
                config=values,
                default_project=project_id,
                operation="add",
            )

    # Supplement with 'change.before' for modified/deleted/replaced resources if prior_state was omitted.
    for ch in parsed.resource_changes:
        if ch.action in {ChangeAction.MODIFIED, ChangeAction.DELETED, ChangeAction.REPLACED} and ch.before:
            mapped = map_terraform_config_to_detailed_asset(
                resource_type=ch.resource_type,
                tf_name=ch.name,
                config=ch.before,
                default_project=project_id,
            )
            if mapped and not any(r.name == mapped.name for r in resources):
                _upsert_resource(resources, mapped)
            elif mapped is None:
                _apply_iam_delta(
                    policies=policies,
                    resource_type=ch.resource_type,
                    tf_name=ch.name,
                    config=ch.before,
                    default_project=project_id,
                    operation="add",
                )

    return SecurityCollectionSnapshot(
        project_id=project_id,
        mode="terraform_prior_state",
        collection_timestamp=datetime.now(timezone.utc),
        resources=resources,
        iam_policies=policies,
        permission_gaps=[],
    )


def _apply_resource_changes_to_snapshot(
    baseline: SecurityCollectionSnapshot,
    parsed: ParsedTerraformPlan,
    project_id: str,
) -> SecurityCollectionSnapshot:
    """Create the proposed after-change snapshot by applying Terraform deltas."""
    proposed = deepcopy(baseline)
    proposed.collection_timestamp = datetime.now(timezone.utc)

    for ch in parsed.resource_changes:
        if ch.action == ChangeAction.NO_OP:
            continue

        # Remove 'before' state for DELETED, REPLACED, or MODIFIED IAM/resource entries.
        if ch.action in {ChangeAction.DELETED, ChangeAction.REPLACED, ChangeAction.MODIFIED}:
            if ch.before:
                before_mapped = map_terraform_config_to_detailed_asset(
                    resource_type=ch.resource_type,
                    tf_name=ch.name,
                    config=ch.before,
                    default_project=project_id,
                )
                if before_mapped and ch.action in {ChangeAction.DELETED, ChangeAction.REPLACED}:
                    _remove_resource(proposed.resources, before_mapped.name)
                elif before_mapped is None:
                    _apply_iam_delta(
                        policies=proposed.iam_policies,
                        resource_type=ch.resource_type,
                        tf_name=ch.name,
                        config=ch.before,
                        default_project=project_id,
                        operation="remove",
                    )
            elif ch.action in {ChangeAction.DELETED, ChangeAction.REPLACED}:
                _remove_resource(proposed.resources, ch.resource_id)

        # Apply 'after' state for ADDED, MODIFIED, or REPLACED.
        if ch.action in {ChangeAction.ADDED, ChangeAction.MODIFIED, ChangeAction.REPLACED} and ch.after:
            after_mapped = map_terraform_config_to_detailed_asset(
                resource_type=ch.resource_type,
                tf_name=ch.name,
                config=ch.after,
                default_project=project_id,
                unknown_fields=ch.unknown_fields,
            )
            if after_mapped:
                _upsert_resource(proposed.resources, after_mapped)
            else:
                _apply_iam_delta(
                    policies=proposed.iam_policies,
                    resource_type=ch.resource_type,
                    tf_name=ch.name,
                    config=ch.after,
                    default_project=project_id,
                    operation="add",
                    unknown_fields=ch.unknown_fields,
                )

    return proposed


def _finding_key(finding: SecurityFinding) -> Tuple[str, str, str]:
    return (finding.rule_id, finding.affected_resource, finding.status.value)


def _diff_findings(
    before_findings: List[SecurityFinding],
    after_findings: List[SecurityFinding],
) -> FindingDiff:
    before_map = {_finding_key(f): f for f in before_findings}
    after_map = {_finding_key(f): f for f in after_findings}

    introduced: List[SecurityFinding] = []
    new_insufficient: List[SecurityFinding] = []
    persisting: List[SecurityFinding] = []
    resolved: List[SecurityFinding] = []

    for key, f in after_map.items():
        if key in before_map:
            persisting.append(f)
        elif f.status == FindingStatus.CONFIRMED:
            introduced.append(f)
        else:
            new_insufficient.append(f)

    for key, f in before_map.items():
        if key not in after_map and f.status == FindingStatus.CONFIRMED:
            resolved.append(f)

    return FindingDiff(
        introduced=introduced,
        resolved=resolved,
        persisting=persisting,
        new_insufficient_data=new_insufficient,
    )


def _path_key(path: AttackPath) -> Tuple[str, str, str, Tuple[str, ...]]:
    return (
        path.scenario_type,
        path.entry_point,
        path.target_resource,
        tuple(path.node_sequence),
    )


def _diff_attack_paths(
    before_res: AttackPathResponse,
    after_res: AttackPathResponse,
) -> AttackPathDiff:
    before_map = {_path_key(p): p for p in before_res.attack_paths}
    after_map = {_path_key(p): p for p in after_res.attack_paths}

    new_paths: List[AttackPath] = []
    worsened_paths: List[AttackPath] = []
    unchanged_paths: List[AttackPath] = []
    resolved_paths: List[AttackPath] = []

    for key, after_p in after_map.items():
        if key not in before_map:
            new_paths.append(after_p)
            continue
        before_p = before_map[key]
        before_cls = CLASSIFICATION_SEVERITY_ORDER[before_p.classification]
        after_cls = CLASSIFICATION_SEVERITY_ORDER[after_p.classification]
        before_score = before_p.risk_score or 0
        after_score = after_p.risk_score or 0
        if after_cls > before_cls or after_score > before_score:
            worsened_paths.append(after_p)
        else:
            unchanged_paths.append(after_p)

    for key, before_p in before_map.items():
        if key not in after_map:
            resolved_paths.append(before_p)

    return AttackPathDiff(
        new_paths=new_paths,
        worsened_paths=worsened_paths,
        resolved_paths=resolved_paths,
        unchanged_paths=unchanged_paths,
    )


def _compute_risk_index(
    findings: List[SecurityFinding],
    paths: List[AttackPath],
) -> Tuple[int, Optional[int]]:
    finding_score = sum(
        FINDING_RISK_WEIGHTS.get(f.severity, 0)
        for f in findings
        if f.status == FindingStatus.CONFIRMED
    )
    path_scores = [
        p.risk_score
        for p in paths
        if p.classification in {PathClassification.CONFIRMED, PathClassification.POTENTIAL}
        and p.risk_score is not None
    ]
    path_component = sum(int(round(s * 0.5)) for s in path_scores)
    peak = max(path_scores) if path_scores else None
    return finding_score + path_component, peak


def _match_change_for_resource(
    target_resource: str,
    changes: List[ParsedResourceChange],
) -> ParsedResourceChange:
    for ch in changes:
        if ch.action == ChangeAction.NO_OP:
            continue
        if ch.resource_id and (
            ch.resource_id == target_resource or ch.resource_id in target_resource
        ):
            return ch
    for ch in changes:
        if ch.action != ChangeAction.NO_OP:
            return ch
    return ParsedResourceChange(
        address="terraform_plan",
        resource_type="plan",
        name="plan",
        action=ChangeAction.NO_OP,
    )


def _build_risk_comparison(
    before_findings: List[SecurityFinding],
    after_findings: List[SecurityFinding],
    before_paths: AttackPathResponse,
    after_paths: AttackPathResponse,
    finding_diff: FindingDiff,
    path_diff: AttackPathDiff,
    changes: List[ParsedResourceChange],
) -> RiskComparison:
    before_idx, before_peak = _compute_risk_index(
        before_findings, before_paths.attack_paths
    )
    after_idx, after_peak = _compute_risk_index(
        after_findings, after_paths.attack_paths
    )
    drivers: List[RiskDriver] = []

    for f in finding_diff.introduced:
        ch = _match_change_for_resource(f.affected_resource, changes)
        weight = FINDING_RISK_WEIGHTS.get(f.severity, 0)
        drivers.append(
            RiskDriver(
                source_address=ch.address,
                action=ch.action,
                category="FINDING_INTRODUCED",
                impact_delta=weight,
                reason=f"Introduced {f.severity.value} finding {f.rule_id} ({f.title}) on {f.affected_resource}",
                reference_id=f.rule_id,
            )
        )

    for f in finding_diff.resolved:
        ch = _match_change_for_resource(f.affected_resource, changes)
        weight = FINDING_RISK_WEIGHTS.get(f.severity, 0)
        drivers.append(
            RiskDriver(
                source_address=ch.address,
                action=ch.action,
                category="FINDING_RESOLVED",
                impact_delta=-weight,
                reason=f"Resolved {f.severity.value} finding {f.rule_id} ({f.title}) on {f.affected_resource}",
                reference_id=f.rule_id,
            )
        )

    for p in path_diff.new_paths:
        if p.risk_score is None:
            continue
        ch = _match_change_for_resource(p.target_resource, changes)
        drivers.append(
            RiskDriver(
                source_address=ch.address,
                action=ch.action,
                category="ATTACK_PATH_ADDED",
                impact_delta=int(round(p.risk_score * 0.5)),
                reason=f"New {p.classification.value} attack path {p.path_id} (score {p.risk_score}/100): {p.title}",
                reference_id=p.path_id,
            )
        )

    for p in path_diff.resolved_paths:
        if p.risk_score is None:
            continue
        ch = _match_change_for_resource(p.target_resource, changes)
        drivers.append(
            RiskDriver(
                source_address=ch.address,
                action=ch.action,
                category="ATTACK_PATH_RESOLVED",
                impact_delta=-int(round(p.risk_score * 0.5)),
                reason=f"Resolved {p.classification.value} attack path {p.path_id} (score {p.risk_score}/100): {p.title}",
                reference_id=p.path_id,
            )
        )

    return RiskComparison(
        before_peak_path_score=before_peak,
        after_peak_path_score=after_peak,
        before_risk_index=before_idx,
        after_risk_index=after_idx,
        risk_delta=after_idx - before_idx,
        drivers=drivers,
    )


def _collect_security_unknowns(changes: List[ParsedResourceChange]) -> List[str]:
    unknown_notes: List[str] = []
    for ch in changes:
        if ch.action == ChangeAction.NO_OP:
            continue
        flagged = [
            f
            for f in ch.unknown_fields
            if f.split(".", 1)[0].split("[", 1)[0] in SECURITY_RELEVANT_UNKNOWN_KEYS
        ]
        if flagged:
            unknown_notes.append(
                f"{ch.address} has apply-time unknown security fields: {', '.join(flagged)}"
            )
    return unknown_notes


def _evaluate_policy_decision(
    settings: Settings,
    finding_diff: FindingDiff,
    path_diff: AttackPathDiff,
    risk_comparison: RiskComparison,
    security_unknown_notes: List[str],
) -> PolicyDecision:
    triggered: List[TriggeredPolicy] = []

    # 1. BLOCK checks
    critical_introduced = [
        f
        for f in finding_diff.introduced
        if f.status == FindingStatus.CONFIRMED and f.severity == FindingSeverity.CRITICAL
    ]
    if settings.policy_block_on_new_critical_finding and critical_introduced:
        triggered.append(
            TriggeredPolicy(
                policy_id="CCG-POL-BLOCK-001",
                decision=PolicyDecisionLevel.BLOCK,
                threshold="policy_block_on_new_critical_finding = true",
                observed_value=f"{len(critical_introduced)} new CRITICAL finding(s)",
                reason=(
                    "Plan introduces confirmed CRITICAL security misconfiguration(s): "
                    + ", ".join(f"{f.rule_id} ({f.affected_resource})" for f in critical_introduced)
                ),
                evidence={
                    "rule_ids": [f.rule_id for f in critical_introduced],
                    "affected_resources": [f.affected_resource for f in critical_introduced],
                },
            )
        )

    blocking_paths = [
        p
        for p in (path_diff.new_paths + path_diff.worsened_paths)
        if p.classification == PathClassification.CONFIRMED
        and (p.risk_score or 0) >= settings.policy_block_min_new_confirmed_path_score
    ]
    if blocking_paths:
        triggered.append(
            TriggeredPolicy(
                policy_id="CCG-POL-BLOCK-002",
                decision=PolicyDecisionLevel.BLOCK,
                threshold=f"CONFIRMED path risk_score >= {settings.policy_block_min_new_confirmed_path_score}",
                observed_value=f"Max new/worsened CONFIRMED score {max(p.risk_score or 0 for p in blocking_paths)}",
                reason=(
                    "Plan introduces or worsens high-risk CONFIRMED attack path(s): "
                    + ", ".join(f"{p.path_id} ({p.risk_score}/100)" for p in blocking_paths)
                ),
                evidence={
                    "path_ids": [p.path_id for p in blocking_paths],
                    "scores": [p.risk_score for p in blocking_paths],
                },
            )
        )

    if risk_comparison.risk_delta >= settings.policy_block_on_risk_delta:
        triggered.append(
            TriggeredPolicy(
                policy_id="CCG-POL-BLOCK-003",
                decision=PolicyDecisionLevel.BLOCK,
                threshold=f"risk_delta >= {settings.policy_block_on_risk_delta}",
                observed_value=f"risk_delta = +{risk_comparison.risk_delta}",
                reason=(
                    f"Net security risk index increased by +{risk_comparison.risk_delta}, "
                    f"exceeding blocking threshold ({settings.policy_block_on_risk_delta})."
                ),
                evidence={
                    "before_risk_index": risk_comparison.before_risk_index,
                    "after_risk_index": risk_comparison.after_risk_index,
                    "risk_delta": risk_comparison.risk_delta,
                },
            )
        )

    # 2. WARN checks
    medium_high_introduced = [
        f
        for f in finding_diff.introduced
        if f.status == FindingStatus.CONFIRMED
        and f.severity in {FindingSeverity.HIGH, FindingSeverity.MEDIUM}
    ]
    if settings.policy_warn_on_noncritical_finding and medium_high_introduced:
        triggered.append(
            TriggeredPolicy(
                policy_id="CCG-POL-WARN-001",
                decision=PolicyDecisionLevel.WARN,
                threshold="Any new CONFIRMED HIGH/MEDIUM finding",
                observed_value=f"{len(medium_high_introduced)} finding(s)",
                reason=(
                    "Plan introduces non-critical security findings requiring review: "
                    + ", ".join(f"{f.rule_id} ({f.severity.value})" for f in medium_high_introduced)
                ),
                evidence={"rule_ids": [f.rule_id for f in medium_high_introduced]},
            )
        )

    warn_paths = [
        p
        for p in (path_diff.new_paths + path_diff.worsened_paths)
        if p.classification == PathClassification.POTENTIAL
        or (
            p.classification == PathClassification.CONFIRMED
            and settings.policy_warn_min_path_score
            <= (p.risk_score or 0)
            < settings.policy_block_min_new_confirmed_path_score
        )
    ]
    if warn_paths:
        triggered.append(
            TriggeredPolicy(
                policy_id="CCG-POL-WARN-002",
                decision=PolicyDecisionLevel.WARN,
                threshold=f"New POTENTIAL path or CONFIRMED path score >= {settings.policy_warn_min_path_score}",
                observed_value=f"{len(warn_paths)} path(s)",
                reason=(
                    "Plan introduces POTENTIAL or moderate-risk attack path(s): "
                    + ", ".join(f"{p.path_id} ({p.classification.value})" for p in warn_paths)
                ),
                evidence={"path_ids": [p.path_id for p in warn_paths]},
            )
        )

    incomplete_new_paths = [
        p
        for p in path_diff.new_paths
        if p.classification == PathClassification.INCOMPLETE
    ]
    if settings.policy_warn_on_incomplete_data and (
        finding_diff.new_insufficient_data
        or incomplete_new_paths
        or security_unknown_notes
    ):
        triggered.append(
            TriggeredPolicy(
                policy_id="CCG-POL-WARN-003",
                decision=PolicyDecisionLevel.WARN,
                threshold="Any INSUFFICIENT_DATA finding, INCOMPLETE path, or unknown security attribute",
                observed_value=(
                    f"{len(finding_diff.new_insufficient_data)} insufficient finding(s), "
                    f"{len(incomplete_new_paths)} incomplete path(s), "
                    f"{len(security_unknown_notes)} unknown resource(s)"
                ),
                reason=(
                    "Some security-relevant fields are unknown until apply or incomplete; "
                    "human review is required before deployment."
                ),
                evidence={
                    "unknown_notes": security_unknown_notes,
                    "incomplete_path_ids": [p.path_id for p in incomplete_new_paths],
                },
            )
        )

    has_block = any(t.decision == PolicyDecisionLevel.BLOCK for t in triggered)
    has_warn = any(t.decision == PolicyDecisionLevel.WARN for t in triggered)

    if has_block:
        return PolicyDecision(
            decision=PolicyDecisionLevel.BLOCK,
            should_block=True,
            summary="BLOCK: Plan violates critical deployment security policies and must not be deployed.",
            triggered_policies=triggered,
        )
    if has_warn:
        return PolicyDecision(
            decision=PolicyDecisionLevel.WARN,
            should_block=False,
            summary="WARN: Plan introduces security risks or incomplete attributes requiring human review.",
            triggered_policies=triggered,
        )
    return PolicyDecision(
        decision=PolicyDecisionLevel.ALLOW,
        should_block=False,
        summary="ALLOW: No blocking policy violations or new security risk triggers detected.",
        triggered_policies=[],
    )


def analyze_terraform_plan(
    plan: Dict[str, Any],
    settings: Settings,
    baseline_mode: BaselineMode = BaselineMode.GCP,
    store_result: bool = True,
) -> ChangeAnalysisResponse:
    """Run Phase 5 predictive change analysis for a Terraform JSON plan."""
    parsed = parse_terraform_plan_json(
        plan=plan,
        default_project_id=settings.gcp_project_id.strip(),
    )

    if baseline_mode == BaselineMode.GCP:
        baseline_snapshot = collect_security_snapshot(settings=settings)
        baseline_label = (
            "live_gcp_cloud_asset_inventory"
            if baseline_snapshot.mode == "real"
            else "explicit_mock_inventory"
        )
        effective_project = baseline_snapshot.project_id
    elif baseline_mode == BaselineMode.PLAN_ONLY:
        effective_project = parsed.inferred_project_id or settings.gcp_project_id.strip()
        if not effective_project:
            raise GCPInventoryError(
                status_code=400,
                error_code="missing_gcp_project_id",
                detail=(
                    "Unable to determine GCP project ID from the Terraform plan or "
                    "GCP_PROJECT_ID configuration."
                ),
            )
        baseline_snapshot = _build_plan_only_baseline(
            parsed=parsed,
            project_id=effective_project,
        )
        baseline_label = "terraform_prior_state"
    else:
        raise GCPInventoryError(
            status_code=400,
            error_code="invalid_baseline_mode",
            detail=f"Unsupported baseline_mode '{baseline_mode}'.",
        )

    proposed_snapshot = _apply_resource_changes_to_snapshot(
        baseline=baseline_snapshot,
        parsed=parsed,
        project_id=effective_project,
    )

    before_scan = evaluate_security_snapshot(baseline_snapshot)
    after_scan = evaluate_security_snapshot(proposed_snapshot)
    finding_diff = _diff_findings(before_scan.findings, after_scan.findings)

    before_paths = analyze_attack_paths(baseline_snapshot)
    after_paths = analyze_attack_paths(proposed_snapshot)
    path_diff = _diff_attack_paths(before_paths, after_paths)

    risk_comparison = _build_risk_comparison(
        before_findings=before_scan.findings,
        after_findings=after_scan.findings,
        before_paths=before_paths,
        after_paths=after_paths,
        finding_diff=finding_diff,
        path_diff=path_diff,
        changes=parsed.resource_changes,
    )

    security_unknown_notes = _collect_security_unknowns(parsed.resource_changes)
    policy_decision = _evaluate_policy_decision(
        settings=settings,
        finding_diff=finding_diff,
        path_diff=path_diff,
        risk_comparison=risk_comparison,
        security_unknown_notes=security_unknown_notes,
    )

    warnings = list(security_unknown_notes)
    if baseline_snapshot.permission_gaps:
        warnings.append(
            "Baseline collection encountered read-only IAM permission gaps; "
            "IAM impact may be incomplete."
        )

    response = ChangeAnalysisResponse(
        analysis_id=str(uuid4()),
        project_id=effective_project,
        baseline_mode=baseline_mode,
        baseline_source_label=baseline_label,
        analysis_timestamp=datetime.now(timezone.utc),
        terraform_version=parsed.terraform_version,
        format_version=parsed.format_version,
        resource_changes=parsed.resource_changes,
        before_finding_counts=before_scan.severity_counts,
        after_finding_counts=after_scan.severity_counts,
        finding_diff=finding_diff,
        before_path_counts=before_paths.classification_counts,
        after_path_counts=after_paths.classification_counts,
        attack_path_diff=path_diff,
        after_graph=after_paths.graph,
        risk_comparison=risk_comparison,
        policy_decision=policy_decision,
        permission_gaps=baseline_snapshot.permission_gaps,
        warnings=warnings,
    )

    if store_result:
        _store_analysis(response)

    return response
