"""Deterministic Phase 2 change classification engine backed by Phase 3 security rules."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.schemas.security import (
    DetailedAssetResource,
    FindingSeverity,
    FindingStatus,
    IamBindingRecord,
    IamPolicyRecord,
    SecurityCollectionSnapshot,
    SecurityFinding,
)
from app.services.security_scan_service import evaluate_security_snapshot

SEVERITY_WEIGHTS: Dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 25,
    FindingSeverity.HIGH: 15,
    FindingSeverity.MEDIUM: 8,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 0,
}

PUBLIC_PRINCIPALS = {"allUsers", "allAuthenticatedUsers"}
BROAD_IAM_ROLES = {"roles/owner", "roles/editor"}
SENSITIVE_PORTS = {"22", "3389"}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


@dataclass
class ChangeClassificationResult:
    """Result of evaluating before/after cloud state for risk classification."""

    classification: str  # SAFE | RISKY | INFORMATIONAL
    risk_delta: int
    reasons: List[str] = field(default_factory=list)
    findings_introduced: List[Dict[str, Any]] = field(default_factory=list)
    findings_resolved: List[Dict[str, Any]] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)


def _bindings_to_policy(
    project_id: str,
    resource_name: str,
    asset_type: str,
    bindings: List[Dict[str, Any]],
) -> Optional[IamPolicyRecord]:
    if not bindings:
        return None
    parsed = [
        IamBindingRecord(
            role=str(item.get("role", "")),
            members=[str(m) for m in item.get("members", [])],
        )
        for item in bindings
        if isinstance(item, dict) and item.get("role")
    ]
    if not parsed:
        return None
    return IamPolicyRecord(
        resource=resource_name,
        asset_type=asset_type,
        project=f"projects/{project_id}",
        bindings=parsed,
    )


def _evaluate_single_state(
    project_id: str,
    state: Optional[Dict[str, Any]],
) -> Tuple[List[SecurityFinding], int]:
    """Evaluate Phase 3 deterministic rules against a single resource state dict."""
    if not state:
        return [], 0

    from datetime import datetime, timezone

    resource = DetailedAssetResource(
        name=str(state.get("resource_name", "")),
        display_name=state.get("display_name"),
        asset_type=str(state.get("asset_type", "")),
        location=state.get("location"),
        state=state.get("state"),
        project=state.get("project") or f"projects/{project_id}",
        labels=dict(state.get("labels") or {}),
        network_tags=list(state.get("network_tags") or []),
        attributes=dict(state.get("attributes") or {}),
    )
    policy = _bindings_to_policy(
        project_id=project_id,
        resource_name=resource.name,
        asset_type=resource.asset_type,
        bindings=list(state.get("iam_bindings") or []),
    )
    snapshot = SecurityCollectionSnapshot(
        project_id=project_id,
        mode="real",
        collection_timestamp=datetime.now(timezone.utc),
        resources=[resource],
        iam_policies=[policy] if policy else [],
        permission_gaps=[],
    )
    scan = evaluate_security_snapshot(snapshot)
    confirmed = [f for f in scan.findings if f.status == FindingStatus.CONFIRMED]
    risk_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in confirmed)
    return confirmed, risk_score


def _serialize_finding_summary(finding: SecurityFinding) -> Dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "risk_classification": finding.risk_classification,
        "affected_resource": finding.affected_resource,
        "evidence": finding.evidence,
    }


def _inspect_binding_risk_signals(
    before_bindings: List[Dict[str, Any]],
    after_bindings: List[Dict[str, Any]],
) -> Tuple[List[str], List[str]]:
    """Detect added/removed broad or public IAM bindings directly."""
    def _pair_set(bindings: List[Dict[str, Any]]) -> set[Tuple[str, str]]:
        pairs: set[Tuple[str, str]] = set()
        for entry in bindings:
            if not isinstance(entry, dict):
                continue
            role = str(entry.get("role", ""))
            for member in entry.get("members", []) or []:
                pairs.add((role, str(member)))
        return pairs

    before_pairs = _pair_set(before_bindings)
    after_pairs = _pair_set(after_bindings)
    added = after_pairs - before_pairs
    removed = before_pairs - after_pairs

    risky_signals: List[str] = []
    safe_signals: List[str] = []

    for role, member in sorted(added):
        if member in PUBLIC_PRINCIPALS:
            risky_signals.append(f"Granted IAM role '{role}' to public principal '{member}'.")
        elif role in BROAD_IAM_ROLES or role.lower().endswith("admin"):
            risky_signals.append(f"Granted broad privileged IAM role '{role}' to '{member}'.")

    for role, member in sorted(removed):
        if member in PUBLIC_PRINCIPALS:
            safe_signals.append(f"Removed public principal '{member}' from role '{role}'.")
        elif role in BROAD_IAM_ROLES or role.lower().endswith("admin"):
            safe_signals.append(f"Removed broad IAM role '{role}' from '{member}'.")

    return risky_signals, safe_signals


def _inspect_bucket_hardening_signals(
    before_attrs: Dict[str, Any],
    after_attrs: Dict[str, Any],
) -> Tuple[List[str], List[str]]:
    """Detect uniform bucket access / public access prevention improvements or regressions."""
    def _extract_pap(attrs: Dict[str, Any]) -> Optional[str]:
        iam_cfg = attrs.get("iamConfiguration")
        if isinstance(iam_cfg, dict):
            return iam_cfg.get("publicAccessPrevention")
        return None

    def _extract_ubla(attrs: Dict[str, Any]) -> Optional[bool]:
        iam_cfg = attrs.get("iamConfiguration")
        if isinstance(iam_cfg, dict):
            ubla = iam_cfg.get("uniformBucketLevelAccess")
            if isinstance(ubla, dict):
                return ubla.get("enabled")
        return None

    risky_signals: List[str] = []
    safe_signals: List[str] = []

    before_pap, after_pap = _extract_pap(before_attrs), _extract_pap(after_attrs)
    if before_pap != "enforced" and after_pap == "enforced":
        safe_signals.append("Enabled storage bucket publicAccessPrevention='enforced'.")
    elif before_pap == "enforced" and after_pap and after_pap != "enforced":
        risky_signals.append(f"Weakened bucket publicAccessPrevention from 'enforced' to '{after_pap}'.")

    before_ubla, after_ubla = _extract_ubla(before_attrs), _extract_ubla(after_attrs)
    if before_ubla is False and after_ubla is True:
        safe_signals.append("Enabled Uniform Bucket-Level Access (uniformBucketLevelAccess.enabled=true).")
    elif before_ubla is True and after_ubla is False:
        risky_signals.append("Disabled Uniform Bucket-Level Access (uniformBucketLevelAccess.enabled=false).")

    return risky_signals, safe_signals


def classify_resource_change(
    project_id: str,
    action: str,
    before_state: Optional[Dict[str, Any]],
    after_state: Optional[Dict[str, Any]],
    changed_fields: Optional[List[Dict[str, Any]]] = None,
) -> ChangeClassificationResult:
    """Classify a resource change as SAFE, RISKY, or INFORMATIONAL using Phase 3 rules."""
    before_findings, before_risk = _evaluate_single_state(project_id, before_state)
    after_findings, after_risk = _evaluate_single_state(project_id, after_state)

    before_map = {(f.rule_id, f.affected_resource): f for f in before_findings}
    after_map = {(f.rule_id, f.affected_resource): f for f in after_findings}

    introduced = [
        f for key, f in after_map.items() if key not in before_map
    ]
    resolved = [
        f for key, f in before_map.items() if key not in after_map
    ]

    risk_delta = after_risk - before_risk
    reasons: List[str] = []
    evidence: Dict[str, Any] = {
        "before_risk_score": before_risk,
        "after_risk_score": after_risk,
        "changed_field_count": len(changed_fields or []),
    }

    before_bindings = list((before_state or {}).get("iam_bindings") or [])
    after_bindings = list((after_state or {}).get("iam_bindings") or [])
    iam_risky, iam_safe = _inspect_binding_risk_signals(before_bindings, after_bindings)

    before_attrs = dict((before_state or {}).get("attributes") or {})
    after_attrs = dict((after_state or {}).get("attributes") or {})
    bucket_risky: List[str] = []
    bucket_safe: List[str] = []
    if ((after_state or before_state) or {}).get("asset_type") == "storage.googleapis.com/Bucket":
        bucket_risky, bucket_safe = _inspect_bucket_hardening_signals(before_attrs, after_attrs)

    for finding in introduced:
        reasons.append(
            f"Introduced {finding.severity.value} finding {finding.rule_id}: {finding.title}."
        )
    for finding in resolved:
        reasons.append(
            f"Resolved {finding.severity.value} finding {finding.rule_id}: {finding.title}."
        )
    reasons.extend(iam_risky)
    reasons.extend(bucket_risky)
    reasons.extend(iam_safe)
    reasons.extend(bucket_safe)

    if action == "CREATED":
        # Never assume resource creation is safe; flag security findings or broad IAM, else INFORMATIONAL.
        if introduced or after_risk > 0 or iam_risky:
            classification = "RISKY"
            if not reasons:
                reasons.append("New resource exhibits confirmed security risks upon initial scan.")
        else:
            classification = "INFORMATIONAL"
            reasons.append("New resource discovered without confirmed security rule violations.")
    elif action == "DELETED":
        if resolved or before_risk > 0:
            classification = "SAFE"
            reasons.append(
                "Removed resource that previously carried confirmed security findings."
            )
        else:
            classification = "INFORMATIONAL"
            reasons.append("Previously tracked resource was no longer present in complete inventory scan.")
    else:
        # MODIFIED
        if introduced or risk_delta > 0 or iam_risky or bucket_risky:
            classification = "RISKY"
            if iam_risky and risk_delta == 0:
                risk_delta = 15
        elif resolved or risk_delta < 0 or iam_safe or bucket_safe:
            classification = "SAFE"
            if risk_delta == 0 and (iam_safe or bucket_safe):
                risk_delta = -10
        else:
            classification = "INFORMATIONAL"
            changed_names = [item.get("field", "") for item in (changed_fields or []) if item.get("field")]
            if changed_names:
                reasons.append(
                    f"Configuration updated on field(s): {', '.join(changed_names[:6])} without changing security finding risk."
                )
            else:
                reasons.append("Resource metadata updated with no security rule impact.")

    if introduced:
        evidence["findings_introduced"] = [_serialize_finding_summary(f) for f in introduced]
    if resolved:
        evidence["findings_resolved"] = [_serialize_finding_summary(f) for f in resolved]

    return ChangeClassificationResult(
        classification=classification,
        risk_delta=risk_delta,
        reasons=reasons,
        findings_introduced=[_serialize_finding_summary(f) for f in introduced],
        findings_resolved=[_serialize_finding_summary(f) for f in resolved],
        evidence=evidence,
    )
