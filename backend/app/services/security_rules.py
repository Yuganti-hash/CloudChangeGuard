"""Deterministic Phase 3 security detection rules and rule registry."""

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.schemas.security import (
    DetailedAssetResource,
    FindingSeverity,
    FindingStatus,
    SecurityCollectionSnapshot,
    SecurityFinding,
)

PUBLIC_IAM_PRINCIPALS = {"allUsers", "allAuthenticatedUsers"}
PRIMITIVE_IAM_ROLES = {"roles/owner", "roles/editor"}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
SENSITIVE_PORTS = {22, 3389}
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


@dataclass(frozen=True)
class RuleDefinition:
    """Metadata and evaluator function for a registered detection rule."""

    rule_id: str
    title: str
    category: str
    evaluator: Callable[[SecurityCollectionSnapshot], List[SecurityFinding]]


def _port_spec_exposes_sensitive_or_all(port_spec: str) -> bool:
    """Return True if a GCP firewall port token covers 22, 3389, or wide ranges."""
    cleaned = str(port_spec).strip()
    if not cleaned:
        return False
    if "-" in cleaned:
        parts = cleaned.split("-", 1)
        try:
            start = int(parts[0])
            end = int(parts[1])
        except ValueError:
            return False
        if start <= 0 and end >= 65535:
            return True
        return any(start <= port <= end for port in SENSITIVE_PORTS)
    try:
        return int(cleaned) in SENSITIVE_PORTS
    except ValueError:
        return False


def _find_exposed_firewall_entries(allowed_rules: List[Any]) -> List[Dict[str, Any]]:
    """Inspect firewall 'allowed' entries for all-ports or SSH/RDP exposure."""
    exposed: List[Dict[str, Any]] = []
    for entry in allowed_rules:
        if not isinstance(entry, dict):
            continue
        protocol = str(entry.get("IPProtocol", "")).lower()
        ports = entry.get("ports")
        if protocol in {"all", "-1"}:
            exposed.append({"IPProtocol": protocol, "ports": ports or ["all"]})
            continue
        if protocol in {"tcp", "udp"}:
            # In GCP VPC firewall rules, omitting 'ports' for tcp/udp allows all ports.
            if not ports:
                exposed.append({"IPProtocol": protocol, "ports": ["all"]})
                continue
            matched_ports = [
                str(p) for p in ports if _port_spec_exposes_sensitive_or_all(str(p))
            ]
            if matched_ports:
                exposed.append({"IPProtocol": protocol, "ports": matched_ports})
    return exposed


def evaluate_ccg_iam_001(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-IAM-001: Public IAM principals (allUsers, allAuthenticatedUsers)."""
    if not snapshot.iam_policies and snapshot.permission_gaps:
        return [
            SecurityFinding(
                rule_id="CCG-IAM-001",
                title="Public IAM Principal Check Incomplete",
                category="IAM",
                severity=FindingSeverity.INFO,
                status=FindingStatus.INSUFFICIENT_DATA,
                risk_classification="UNVERIFIED_CONFIGURATION",
                affected_resource=f"projects/{snapshot.project_id}",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                evidence={
                    "missing_data": "iam_policies",
                    "permission_gaps": snapshot.permission_gaps,
                },
                explanation=(
                    "Unable to evaluate public IAM principals because IAM policy "
                    "search was blocked by missing read-only permissions."
                ),
                remediation=(
                    "Ensure the caller has roles/cloudasset.viewer "
                    "(cloudasset.assets.searchAllIamPolicies) on the target project."
                ),
            )
        ]

    findings: List[SecurityFinding] = []
    for policy in snapshot.iam_policies:
        for binding in policy.bindings:
            public_members = [
                m for m in binding.members if m in PUBLIC_IAM_PRINCIPALS
            ]
            if public_members:
                findings.append(
                    SecurityFinding(
                        rule_id="CCG-IAM-001",
                        title="Public IAM Principal Granted Access",
                        category="IAM",
                        severity=FindingSeverity.CRITICAL,
                        status=FindingStatus.CONFIRMED,
                        risk_classification="DIRECT_EXPOSURE",
                        affected_resource=policy.resource,
                        asset_type=policy.asset_type,
                        evidence={
                            "role": binding.role,
                            "public_members": public_members,
                            "all_members_in_binding": binding.members,
                        },
                        explanation=(
                            f"IAM binding '{binding.role}' grants access to public "
                            f"principal(s) {', '.join(public_members)}, exposing the "
                            "resource to anonymous or any Google-authenticated user."
                        ),
                        remediation=(
                            "Remove allUsers and allAuthenticatedUsers from this IAM "
                            "binding and grant access only to explicit, least-privilege principals."
                        ),
                    )
                )
    return findings


def evaluate_ccg_iam_002(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-IAM-002: Broad primitive IAM roles (roles/owner, roles/editor)."""
    if not snapshot.iam_policies and snapshot.permission_gaps:
        return [
            SecurityFinding(
                rule_id="CCG-IAM-002",
                title="Primitive IAM Role Check Incomplete",
                category="IAM",
                severity=FindingSeverity.INFO,
                status=FindingStatus.INSUFFICIENT_DATA,
                risk_classification="UNVERIFIED_CONFIGURATION",
                affected_resource=f"projects/{snapshot.project_id}",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                evidence={
                    "missing_data": "iam_policies",
                    "permission_gaps": snapshot.permission_gaps,
                },
                explanation=(
                    "Unable to evaluate primitive IAM role assignments because IAM "
                    "policy search returned a permission gap."
                ),
                remediation=(
                    "Ensure the caller has roles/cloudasset.viewer "
                    "(cloudasset.assets.searchAllIamPolicies) on the target project."
                ),
            )
        ]

    findings: List[SecurityFinding] = []
    for policy in snapshot.iam_policies:
        for binding in policy.bindings:
            if binding.role in PRIMITIVE_IAM_ROLES and binding.members:
                findings.append(
                    SecurityFinding(
                        rule_id="CCG-IAM-002",
                        title="Broad Primitive IAM Role Assignment",
                        category="IAM",
                        severity=FindingSeverity.MEDIUM,
                        status=FindingStatus.CONFIRMED,
                        risk_classification="PRIVILEGE_HYGIENE_RISK",
                        affected_resource=policy.resource,
                        asset_type=policy.asset_type,
                        evidence={
                            "role": binding.role,
                            "members": binding.members,
                            "member_count": len(binding.members),
                        },
                        explanation=(
                            f"Primitive role '{binding.role}' grants broad permissions "
                            "across nearly all GCP services. This is a least-privilege "
                            "hygiene and blast-radius risk rather than proof of active exploitation."
                        ),
                        remediation=(
                            f"Replace '{binding.role}' with scoped predefined or custom "
                            "IAM roles limited to the specific actions each principal requires."
                        ),
                    )
                )
    return findings


def evaluate_ccg_iam_003(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-IAM-003: User-managed service-account keys."""
    findings: List[SecurityFinding] = []
    for res in snapshot.resources:
        if res.asset_type != "iam.googleapis.com/ServiceAccountKey":
            continue
        key_type = res.attributes.get("keyType")
        if key_type is None:
            findings.append(
                SecurityFinding(
                    rule_id="CCG-IAM-003",
                    title="Service Account Key Type Unavailable",
                    category="IAM",
                    severity=FindingSeverity.INFO,
                    status=FindingStatus.INSUFFICIENT_DATA,
                    risk_classification="UNVERIFIED_CONFIGURATION",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={
                        "missing_fields": ["keyType"],
                        "observed_attribute_keys": sorted(res.attributes.keys()),
                    },
                    explanation=(
                        "A service account key asset was found, but its keyType "
                        "attribute was not available to confirm whether it is user-managed."
                    ),
                    remediation=(
                        "Collect full versionedResources attributes via Cloud Asset "
                        "Inventory or inspect service account keys directly."
                    ),
                )
            )
            continue

        if str(key_type).upper() == "USER_MANAGED":
            evidence: Dict[str, Any] = {"keyType": key_type}
            for optional_field in ("keyOrigin", "keyAlgorithm", "validAfterTime", "validBeforeTime"):
                if optional_field in res.attributes:
                    evidence[optional_field] = res.attributes[optional_field]
            findings.append(
                SecurityFinding(
                    rule_id="CCG-IAM-003",
                    title="User-Managed Service Account Key Detected",
                    category="IAM",
                    severity=FindingSeverity.MEDIUM,
                    status=FindingStatus.CONFIRMED,
                    risk_classification="CREDENTIAL_HYGIENE_RISK",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence=evidence,
                    explanation=(
                        "A user-managed service account key exists. Static keys increase "
                        "credential-leak and rotation risk compared to ADC or Workload "
                        "Identity, though existence alone does not prove compromise."
                    ),
                    remediation=(
                        "Migrate workloads to short-lived credentials (ADC, Workload "
                        "Identity, or attached service accounts) and revoke unused user-managed keys."
                    ),
                )
            )
    return findings


def evaluate_ccg_net_001(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-NET-001: Public ingress firewall rules exposing SSH, RDP, or unrestricted ports."""
    findings: List[SecurityFinding] = []
    for res in snapshot.resources:
        if res.asset_type != "compute.googleapis.com/Firewall":
            continue

        attrs = res.attributes
        direction = attrs.get("direction")
        disabled = attrs.get("disabled")
        source_ranges = attrs.get("sourceRanges")
        allowed = attrs.get("allowed")

        if direction is not None and str(direction).upper() != "INGRESS":
            continue
        if disabled is True:
            continue

        missing_fields = [
            field
            for field, val in (
                ("direction", direction),
                ("sourceRanges", source_ranges),
                ("allowed", allowed),
            )
            if val is None
        ]
        if missing_fields:
            findings.append(
                SecurityFinding(
                    rule_id="CCG-NET-001",
                    title="Firewall Rule Attributes Incomplete",
                    category="NETWORK",
                    severity=FindingSeverity.INFO,
                    status=FindingStatus.INSUFFICIENT_DATA,
                    risk_classification="UNVERIFIED_CONFIGURATION",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={
                        "missing_fields": missing_fields,
                        "observed_attribute_keys": sorted(attrs.keys()),
                    },
                    explanation=(
                        "Firewall rule asset was discovered without complete direction, "
                        "sourceRanges, or allowed port attributes."
                    ),
                    remediation=(
                        "Ensure versionedResources are retrieved in Cloud Asset Inventory "
                        "before evaluating firewall ingress exposure."
                    ),
                )
            )
            continue

        public_ranges = [str(r) for r in source_ranges if str(r) in PUBLIC_CIDRS]
        if not public_ranges:
            continue

        exposed_entries = _find_exposed_firewall_entries(allowed)
        if exposed_entries:
            findings.append(
                SecurityFinding(
                    rule_id="CCG-NET-001",
                    title="Public Ingress Firewall Exposes Sensitive or All Ports",
                    category="NETWORK",
                    severity=FindingSeverity.CRITICAL,
                    status=FindingStatus.CONFIRMED,
                    risk_classification="DIRECT_EXPOSURE",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={
                        "direction": direction,
                        "disabled": bool(disabled),
                        "public_source_ranges": public_ranges,
                        "exposed_allowed_rules": exposed_entries,
                    },
                    explanation=(
                        f"Active INGRESS firewall rule allows traffic from {', '.join(public_ranges)} "
                        "to SSH (22), RDP (3389), or unrestricted ports, directly exposing "
                        "targeted workloads to the public internet."
                    ),
                    remediation=(
                        "Restrict sourceRanges to trusted corporate/admin CIDRs or use "
                        "Identity-Aware Proxy (IAP) TCP forwarding instead of public ingress."
                    ),
                )
            )
    return findings


def evaluate_ccg_net_002(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-NET-002: Default VPC network detection."""
    findings: List[SecurityFinding] = []
    for res in snapshot.resources:
        if res.asset_type != "compute.googleapis.com/Network":
            continue
        is_default = (
            (res.display_name or "").strip().lower() == "default"
            or res.name.rstrip("/").endswith("/global/networks/default")
        )
        if not is_default:
            continue

        evidence: Dict[str, Any] = {
            "display_name": res.display_name,
            "network_name": res.name,
        }
        if "autoCreateSubnetworks" in res.attributes:
            evidence["autoCreateSubnetworks"] = res.attributes["autoCreateSubnetworks"]

        findings.append(
            SecurityFinding(
                rule_id="CCG-NET-002",
                title="Default VPC Network Present",
                category="NETWORK",
                severity=FindingSeverity.LOW,
                status=FindingStatus.CONFIRMED,
                risk_classification="ARCHITECTURAL_HYGIENE",
                affected_resource=res.name,
                asset_type=res.asset_type,
                evidence=evidence,
                explanation=(
                    "The GCP default VPC network is present. It auto-provisions subnets "
                    "across regions and often ships with permissive default rules; this is "
                    "an architectural hygiene finding rather than a standalone exploit."
                ),
                remediation=(
                    "Adopt custom-mode VPC networks with explicit regional subnets and "
                    "least-privilege firewall policies, and remove the unused default VPC."
                ),
            )
        )
    return findings


def _extract_iam_config(res: DetailedAssetResource) -> Optional[Dict[str, Any]]:
    cfg = res.attributes.get("iamConfiguration")
    return cfg if isinstance(cfg, dict) else None


def evaluate_ccg_str_001(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-STR-001: Cloud Storage Uniform Bucket-Level Access not enabled."""
    findings: List[SecurityFinding] = []
    for res in snapshot.resources:
        if res.asset_type != "storage.googleapis.com/Bucket":
            continue
        iam_cfg = _extract_iam_config(res)
        ubla = iam_cfg.get("uniformBucketLevelAccess") if iam_cfg else None
        enabled = ubla.get("enabled") if isinstance(ubla, dict) else None

        if enabled is None:
            findings.append(
                SecurityFinding(
                    rule_id="CCG-STR-001",
                    title="Uniform Bucket-Level Access Setting Unavailable",
                    category="STORAGE",
                    severity=FindingSeverity.INFO,
                    status=FindingStatus.INSUFFICIENT_DATA,
                    risk_classification="UNVERIFIED_CONFIGURATION",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={
                        "missing_fields": ["iamConfiguration.uniformBucketLevelAccess.enabled"],
                        "observed_attribute_keys": sorted(res.attributes.keys()),
                    },
                    explanation=(
                        "Storage bucket was discovered without iamConfiguration."
                        "uniformBucketLevelAccess metadata, so uniform access status cannot be verified."
                    ),
                    remediation=(
                        "Ensure versionedResources bucket configuration is included in the scan."
                    ),
                )
            )
            continue

        if enabled is False:
            findings.append(
                SecurityFinding(
                    rule_id="CCG-STR-001",
                    title="Uniform Bucket-Level Access Not Enabled",
                    category="STORAGE",
                    severity=FindingSeverity.MEDIUM,
                    status=FindingStatus.CONFIRMED,
                    risk_classification="HARDENING_GAP",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={"iamConfiguration": {"uniformBucketLevelAccess": ubla}},
                    explanation=(
                        "Uniform Bucket-Level Access is disabled, allowing legacy object ACLs "
                        "alongside IAM policies. This is a defense-in-depth hardening gap "
                        "rather than evidence that the bucket is publicly exposed."
                    ),
                    remediation=(
                        "Enable Uniform Bucket-Level Access on the bucket to enforce "
                        "consistent IAM-only access control."
                    ),
                )
            )
    return findings


def evaluate_ccg_str_002(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-STR-002: Cloud Storage Public Access Prevention not enforced."""
    findings: List[SecurityFinding] = []
    for res in snapshot.resources:
        if res.asset_type != "storage.googleapis.com/Bucket":
            continue
        iam_cfg = _extract_iam_config(res)
        pap = iam_cfg.get("publicAccessPrevention") if iam_cfg else None

        if pap is None:
            findings.append(
                SecurityFinding(
                    rule_id="CCG-STR-002",
                    title="Bucket Public Access Prevention Setting Unavailable",
                    category="STORAGE",
                    severity=FindingSeverity.INFO,
                    status=FindingStatus.INSUFFICIENT_DATA,
                    risk_classification="UNVERIFIED_CONFIGURATION",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={
                        "missing_fields": ["iamConfiguration.publicAccessPrevention"],
                        "observed_attribute_keys": sorted(res.attributes.keys()),
                    },
                    explanation=(
                        "Storage bucket was discovered without iamConfiguration."
                        "publicAccessPrevention metadata, so enforcement cannot be verified."
                    ),
                    remediation=(
                        "Ensure versionedResources bucket configuration is included in the scan."
                    ),
                )
            )
            continue

        if str(pap).lower() != "enforced":
            findings.append(
                SecurityFinding(
                    rule_id="CCG-STR-002",
                    title="Bucket Public Access Prevention Not Enforced",
                    category="STORAGE",
                    severity=FindingSeverity.MEDIUM,
                    status=FindingStatus.CONFIRMED,
                    risk_classification="HARDENING_GAP",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={"iamConfiguration": {"publicAccessPrevention": pap}},
                    explanation=(
                        f"Public Access Prevention is set to '{pap}' rather than 'enforced'. "
                        "This is a preventative hardening gap rather than confirmation that "
                        "bucket objects are currently public."
                    ),
                    remediation=(
                        "Set publicAccessPrevention to 'enforced' on non-public Cloud "
                        "Storage buckets (or via organization policy)."
                    ),
                )
            )
    return findings


def _inspect_compute_exposure(
    attrs: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Extract external access configs and broad service-account scopes from VM attributes."""
    external_access: List[Dict[str, Any]] = []
    for iface in attrs.get("networkInterfaces") or []:
        if not isinstance(iface, dict):
            continue
        for ac in iface.get("accessConfigs") or []:
            if not isinstance(ac, dict):
                continue
            if ac.get("natIP") or ac.get("type") == "ONE_TO_ONE_NAT":
                external_access.append(
                    {
                        "network": iface.get("network"),
                        "type": ac.get("type"),
                        "natIP": ac.get("natIP"),
                    }
                )

    broad_sas: List[Dict[str, Any]] = []
    for sa in attrs.get("serviceAccounts") or []:
        if not isinstance(sa, dict):
            continue
        scopes = [str(s) for s in (sa.get("scopes") or [])]
        email = str(sa.get("email", ""))
        if CLOUD_PLATFORM_SCOPE in scopes:
            broad_sas.append(
                {
                    "email": email,
                    "is_default_compute_sa": email.endswith(
                        "-compute@developer.gserviceaccount.com"
                    ),
                    "broad_scope": CLOUD_PLATFORM_SCOPE,
                }
            )
    return external_access, broad_sas


def evaluate_ccg_cmp_001(snapshot: SecurityCollectionSnapshot) -> List[SecurityFinding]:
    """CCG-CMP-001: Compute instances with external IPs or overly broad service-account access."""
    findings: List[SecurityFinding] = []
    for res in snapshot.resources:
        if res.asset_type != "compute.googleapis.com/Instance":
            continue

        attrs = res.attributes
        has_net_field = "networkInterfaces" in attrs
        has_sa_field = "serviceAccounts" in attrs
        if not has_net_field and not has_sa_field:
            findings.append(
                SecurityFinding(
                    rule_id="CCG-CMP-001",
                    title="Compute Instance Network and Service Account Data Unavailable",
                    category="COMPUTE",
                    severity=FindingSeverity.INFO,
                    status=FindingStatus.INSUFFICIENT_DATA,
                    risk_classification="UNVERIFIED_CONFIGURATION",
                    affected_resource=res.name,
                    asset_type=res.asset_type,
                    evidence={
                        "missing_fields": ["networkInterfaces", "serviceAccounts"],
                        "observed_attribute_keys": sorted(attrs.keys()),
                    },
                    explanation=(
                        "Compute Engine instance was discovered without networkInterfaces "
                        "or serviceAccounts configuration fields."
                    ),
                    remediation=(
                        "Ensure versionedResources instance attributes are retrieved via Cloud Asset Inventory."
                    ),
                )
            )
            continue

        external_access, broad_sas = _inspect_compute_exposure(attrs)
        if not external_access and not broad_sas:
            continue

        if external_access and broad_sas:
            severity = FindingSeverity.HIGH
            classification = "EXPOSURE_AND_PRIVILEGE_RISK"
            title = "Compute Instance Has External IP and Broad Service Account Scope"
            detail = (
                "Instance exposes an external network accessConfig and attaches a "
                "service account with the full cloud-platform OAuth scope."
            )
        elif external_access:
            severity = FindingSeverity.MEDIUM
            classification = "PUBLIC_NETWORK_EXPOSURE"
            title = "Compute Instance Configured with External IP"
            detail = (
                "Instance has an external accessConfig on a network interface, "
                "increasing direct internet reachability."
            )
        else:
            severity = FindingSeverity.MEDIUM
            classification = "PRIVILEGE_HYGIENE_RISK"
            title = "Compute Instance Uses Broad Cloud-Platform Service Account Scope"
            detail = (
                "Instance is configured with the full cloud-platform OAuth scope, "
                "widening potential lateral blast radius."
            )

        evidence: Dict[str, Any] = {}
        if external_access:
            evidence["external_access_configs"] = external_access
        if broad_sas:
            evidence["broad_service_accounts"] = broad_sas

        findings.append(
            SecurityFinding(
                rule_id="CCG-CMP-001",
                title=title,
                category="COMPUTE",
                severity=severity,
                status=FindingStatus.CONFIRMED,
                risk_classification=classification,
                affected_resource=res.name,
                asset_type=res.asset_type,
                evidence=evidence,
                explanation=detail,
                remediation=(
                    "Use private instances with Cloud NAT/IAP where external IPs are not "
                    "required, and attach a dedicated service account with scoped IAM roles."
                ),
            )
        )
    return findings


SECURITY_RULE_REGISTRY: Tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="CCG-IAM-001",
        title="Public IAM Principal Granted Access",
        category="IAM",
        evaluator=evaluate_ccg_iam_001,
    ),
    RuleDefinition(
        rule_id="CCG-IAM-002",
        title="Broad Primitive IAM Role Assignment",
        category="IAM",
        evaluator=evaluate_ccg_iam_002,
    ),
    RuleDefinition(
        rule_id="CCG-IAM-003",
        title="User-Managed Service Account Key Detected",
        category="IAM",
        evaluator=evaluate_ccg_iam_003,
    ),
    RuleDefinition(
        rule_id="CCG-NET-001",
        title="Public Ingress Firewall Exposes Sensitive or All Ports",
        category="NETWORK",
        evaluator=evaluate_ccg_net_001,
    ),
    RuleDefinition(
        rule_id="CCG-NET-002",
        title="Default VPC Network Present",
        category="NETWORK",
        evaluator=evaluate_ccg_net_002,
    ),
    RuleDefinition(
        rule_id="CCG-STR-001",
        title="Uniform Bucket-Level Access Not Enabled",
        category="STORAGE",
        evaluator=evaluate_ccg_str_001,
    ),
    RuleDefinition(
        rule_id="CCG-STR-002",
        title="Bucket Public Access Prevention Not Enforced",
        category="STORAGE",
        evaluator=evaluate_ccg_str_002,
    ),
    RuleDefinition(
        rule_id="CCG-CMP-001",
        title="Compute Instance Exposure or Broad Service Account Scope",
        category="COMPUTE",
        evaluator=evaluate_ccg_cmp_001,
    ),
)
