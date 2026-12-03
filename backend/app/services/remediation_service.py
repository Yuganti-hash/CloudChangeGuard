"""Remediation Knowledge Engine converting Phase 3 findings into actionable guidance."""

from dataclasses import dataclass
import hashlib
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.core.config import Settings
from app.schemas.recommendations import (
    RecommendationsResponse,
    RecommendationSummary,
    RemediationStatus,
    SecurityRecommendation,
    TerraformSnippet,
)
from app.schemas.security import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
    SecurityScanResponse,
)
from app.services.security_scan_service import run_security_scan

SEVERITY_ORDER = {
    FindingSeverity.CRITICAL: 0,
    FindingSeverity.HIGH: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 4,
}

# In-memory scan baseline per project within the current server process so
# RESOLVED status is only reported when a subsequent scan verifies absence.
_PREVIOUS_SCAN_FINDINGS: Dict[str, Dict[Tuple[str, str], SecurityFinding]] = {}


def clear_remediation_history() -> None:
    """Clear in-memory previous scan tracking (primarily for tests)."""
    _PREVIOUS_SCAN_FINDINGS.clear()


@dataclass(frozen=True)
class RemediationTemplate:
    """Structured guidance entry for a known CloudChangeGuard finding rule."""

    title: str
    why_it_matters: str
    recommended_remediation: str
    expected_improvement: str
    verification_instructions: List[str]
    terraform_builder: Optional[Callable[[SecurityFinding], Optional[TerraformSnippet]]] = None


def _build_iam_001_terraform(finding: SecurityFinding) -> TerraformSnippet:
    if finding.asset_type == "storage.googleapis.com/Bucket":
        return TerraformSnippet(
            resource_type="google_storage_bucket_iam_member",
            hcl=(
                'resource "google_storage_bucket_iam_member" "restricted_access" {\n'
                '  bucket = "<BUCKET_NAME>"\n'
                '  role   = "<LEAST_PRIVILEGE_STORAGE_ROLE>"\n'
                '  member = "group:<TRUSTED_GROUP_EMAIL>"\n'
                "}"
            ),
            placeholders=["<BUCKET_NAME>", "<LEAST_PRIVILEGE_STORAGE_ROLE>", "<TRUSTED_GROUP_EMAIL>"],
        )
    return TerraformSnippet(
        resource_type="google_project_iam_member",
        hcl=(
            'resource "google_project_iam_member" "restricted_access" {\n'
            '  project = "<PROJECT_ID>"\n'
            '  role    = "<LEAST_PRIVILEGE_ROLE>"\n'
            '  member  = "group:<TRUSTED_GROUP_EMAIL>"\n'
            "}"
        ),
        placeholders=["<PROJECT_ID>", "<LEAST_PRIVILEGE_ROLE>", "<TRUSTED_GROUP_EMAIL>"],
    )


def _build_iam_002_terraform(_finding: SecurityFinding) -> TerraformSnippet:
    return TerraformSnippet(
        resource_type="google_project_iam_member",
        hcl=(
            'resource "google_project_iam_member" "scoped_role" {\n'
            '  project = "<PROJECT_ID>"\n'
            '  role    = "<PREDEFINED_OR_CUSTOM_ROLE>" # e.g. roles/viewer or roles/storage.objectAdmin\n'
            '  member  = "user:<PRINCIPAL_EMAIL>"\n'
            "}"
        ),
        placeholders=["<PROJECT_ID>", "<PREDEFINED_OR_CUSTOM_ROLE>", "<PRINCIPAL_EMAIL>"],
    )


def _build_iam_003_terraform(_finding: SecurityFinding) -> TerraformSnippet:
    return TerraformSnippet(
        resource_type="google_service_account_iam_member",
        hcl=(
            '# Prefer Workload Identity Federation / ADC over static user-managed keys\n'
            'resource "google_service_account_iam_member" "wif_binding" {\n'
            '  service_account_id = "projects/<PROJECT_ID>/serviceAccounts/<SA_EMAIL>"\n'
            '  role               = "roles/iam.workloadIdentityUser"\n'
            '  member             = "principalSet://iam.googleapis.com/projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>/attribute.repository/<ORG_REPO>"\n'
            "}"
        ),
        placeholders=["<PROJECT_ID>", "<SA_EMAIL>", "<PROJECT_NUMBER>", "<POOL_ID>", "<ORG_REPO>"],
    )


def _build_net_001_terraform(_finding: SecurityFinding) -> TerraformSnippet:
    return TerraformSnippet(
        resource_type="google_compute_firewall",
        hcl=(
            'resource "google_compute_firewall" "restricted_admin_ingress" {\n'
            '  name      = "<FIREWALL_RULE_NAME>"\n'
            '  project   = "<PROJECT_ID>"\n'
            '  network   = "<VPC_NETWORK_NAME>"\n'
            '  direction = "INGRESS"\n'
            '  priority  = 1000\n\n'
            "  allow {\n"
            '    protocol = "tcp"\n'
            '    ports    = ["22"]\n'
            "  }\n\n"
            "  # Restrict to approved admin CIDR(s) or Google IAP TCP forwarding range (35.235.240.0/20)\n"
            '  source_ranges = ["<APPROVED_ADMIN_CIDR>"]\n'
            '  target_tags   = ["<TARGET_VM_TAG>"]\n'
            "}"
        ),
        placeholders=["<FIREWALL_RULE_NAME>", "<PROJECT_ID>", "<VPC_NETWORK_NAME>", "<APPROVED_ADMIN_CIDR>", "<TARGET_VM_TAG>"],
    )


def _build_net_002_terraform(_finding: SecurityFinding) -> TerraformSnippet:
    return TerraformSnippet(
        resource_type="google_compute_network",
        hcl=(
            'resource "google_compute_network" "custom_vpc" {\n'
            '  name                    = "<CUSTOM_VPC_NAME>"\n'
            '  project                 = "<PROJECT_ID>"\n'
            "  auto_create_subnetworks = false\n"
            "}\n\n"
            'resource "google_compute_subnetwork" "regional_subnet" {\n'
            '  name          = "<SUBNET_NAME>"\n'
            '  project       = "<PROJECT_ID>"\n'
            '  region        = "<GCP_REGION>"\n'
            '  network       = google_compute_network.custom_vpc.id\n'
            '  ip_cidr_range = "<SUBNET_CIDR>"\n'
            "}"
        ),
        placeholders=["<CUSTOM_VPC_NAME>", "<PROJECT_ID>", "<SUBNET_NAME>", "<GCP_REGION>", "<SUBNET_CIDR>"],
    )


def _build_str_001_terraform(_finding: SecurityFinding) -> TerraformSnippet:
    return TerraformSnippet(
        resource_type="google_storage_bucket",
        hcl=(
            'resource "google_storage_bucket" "hardened_bucket" {\n'
            '  name                        = "<BUCKET_NAME>"\n'
            '  project                     = "<PROJECT_ID>"\n'
            '  location                    = "<BUCKET_LOCATION>"\n'
            "  uniform_bucket_level_access = true\n"
            "}"
        ),
        placeholders=["<BUCKET_NAME>", "<PROJECT_ID>", "<BUCKET_LOCATION>"],
    )


def _build_str_002_terraform(_finding: SecurityFinding) -> TerraformSnippet:
    return TerraformSnippet(
        resource_type="google_storage_bucket",
        hcl=(
            'resource "google_storage_bucket" "enforced_pap_bucket" {\n'
            '  name                     = "<BUCKET_NAME>"\n'
            '  project                  = "<PROJECT_ID>"\n'
            '  location                 = "<BUCKET_LOCATION>"\n'
            '  public_access_prevention = "enforced"\n'
            "}"
        ),
        placeholders=["<BUCKET_NAME>", "<PROJECT_ID>", "<BUCKET_LOCATION>"],
    )


def _build_cmp_001_terraform(_finding: SecurityFinding) -> TerraformSnippet:
    return TerraformSnippet(
        resource_type="google_compute_instance",
        hcl=(
            'resource "google_compute_instance" "hardened_vm" {\n'
            '  name         = "<INSTANCE_NAME>"\n'
            '  project      = "<PROJECT_ID>"\n'
            '  zone         = "<GCP_ZONE>"\n'
            '  machine_type = "<MACHINE_TYPE>"\n\n'
            "  network_interface {\n"
            '    subnetwork = "<CUSTOM_SUBNETWORK>"\n'
            "    # Omit access_config to keep the instance private; use Cloud NAT / IAP\n"
            "  }\n\n"
            "  service_account {\n"
            '    email  = "<DEDICATED_LEAST_PRIVILEGE_SA_EMAIL>"\n'
            '    scopes = ["https://www.googleapis.com/auth/logging.write", "https://www.googleapis.com/auth/monitoring.write"]\n'
            "  }\n"
            "}"
        ),
        placeholders=["<INSTANCE_NAME>", "<PROJECT_ID>", "<GCP_ZONE>", "<MACHINE_TYPE>", "<CUSTOM_SUBNETWORK>", "<DEDICATED_LEAST_PRIVILEGE_SA_EMAIL>"],
    )


REMEDIATION_CATALOG: Dict[str, RemediationTemplate] = {
    "CCG-IAM-001": RemediationTemplate(
        title="Remove Public IAM Principals (allUsers / allAuthenticatedUsers)",
        why_it_matters=(
            "Public IAM bindings expose project or bucket permissions to anonymous users "
            "(allUsers) or any Google account worldwide (allAuthenticatedUsers), leading to "
            "unauthorized data access or privilege abuse."
        ),
        recommended_remediation=(
            "Remove allUsers and allAuthenticatedUsers from the IAM policy binding and "
            "grant access only to explicit, least-privilege user, group, or service account principals."
        ),
        expected_improvement=(
            "Eliminates unauthenticated or globally authenticated public access to the resource."
        ),
        verification_instructions=[
            "Inspect the resource IAM policy in read-only mode (e.g., gcloud projects/storage IAM get commands) to verify allUsers and allAuthenticatedUsers are absent.",
            "Re-run CloudChangeGuard Security Findings scan and confirm CCG-IAM-001 is no longer reported.",
        ],
        terraform_builder=_build_iam_001_terraform,
    ),
    "CCG-IAM-002": RemediationTemplate(
        title="Replace Broad Primitive IAM Role with Least-Privilege Predefined Roles",
        why_it_matters=(
            "Primitive roles (roles/owner, roles/editor) grant thousands of permissions across "
            "nearly all GCP services. If the assigned identity is compromised, the blast radius "
            "spans the entire project."
        ),
        recommended_remediation=(
            "Audit the specific operations the principal performs, assign scoped predefined or "
            "custom IAM roles matching only those tasks, and remove roles/owner or roles/editor "
            "once equivalent scoped access is verified."
        ),
        expected_improvement=(
            "Enforces least-privilege access control and substantially lowers potential compromise blast radius."
        ),
        verification_instructions=[
            "Run 'gcloud projects get-iam-policy <PROJECT_ID>' (read-only) to verify the principal holds only scoped predefined/custom roles.",
            "Confirm workloads or operator tasks continue working before revoking the primitive role, then re-scan in CloudChangeGuard.",
        ],
        terraform_builder=_build_iam_002_terraform,
    ),
    "CCG-IAM-003": RemediationTemplate(
        title="Migrate Away from User-Managed Service Account Keys",
        why_it_matters=(
            "Static user-managed private keys are long-lived credentials that can be accidentally "
            "committed to source control or exfiltrated, bypassing short-lived token controls."
        ),
        recommended_remediation=(
            "Migrate applications and CI/CD pipelines to keyless authentication using Application "
            "Default Credentials (ADC), attached service accounts, or Workload Identity Federation, "
            "then revoke and delete unused user-managed keys."
        ),
        expected_improvement=(
            "Eliminates long-lived static secrets and ensures short-lived, automatically rotated credentials."
        ),
        verification_instructions=[
            "Run 'gcloud iam service-accounts keys list --iam-account <SA_EMAIL> --managed-by=user' (read-only) to verify no active user-managed keys remain.",
            "Re-run CloudChangeGuard Security Findings scan and confirm CCG-IAM-003 clears.",
        ],
        terraform_builder=_build_iam_003_terraform,
    ),
    "CCG-NET-001": RemediationTemplate(
        title="Restrict Public Firewall Ingress to Approved CIDRs or IAP",
        why_it_matters=(
            "Ingress rules allowing 0.0.0.0/0 or ::/0 on SSH (22), RDP (3389), or all ports "
            "expose virtual machines directly to automated internet scanning and credential/exploit attacks."
        ),
        recommended_remediation=(
            "Replace 0.0.0.0/0 and ::/0 source_ranges with approved corporate/VPN CIDR blocks, or "
            "use Identity-Aware Proxy (IAP) TCP forwarding (35.235.240.0/20) with explicit target_tags."
        ),
        expected_improvement=(
            "Removes direct public internet exposure to administrative or unrestricted network ports."
        ),
        verification_instructions=[
            "Run 'gcloud compute firewall-rules describe <FIREWALL_NAME>' (read-only) to confirm sourceRanges no longer includes 0.0.0.0/0 or ::/0.",
            "Re-run CloudChangeGuard Security Findings and Attack Paths scans to verify CCG-NET-001 and related public-ingress paths are resolved.",
        ],
        terraform_builder=_build_net_001_terraform,
    ),
    "CCG-NET-002": RemediationTemplate(
        title="Migrate Workloads from Default VPC to Custom-Mode VPC",
        why_it_matters=(
            "The default VPC creates subnets in every region with predictable IP ranges and "
            "default firewall conventions that increase unintended lateral reachability."
        ),
        recommended_remediation=(
            "Provision a custom-mode VPC (auto_create_subnetworks = false) with explicit regional "
            "subnets and deny-by-default firewall policies, migrate workloads, and delete the default VPC."
        ),
        expected_improvement=(
            "Establishes deliberate network segmentation and eliminates unused regional subnets."
        ),
        verification_instructions=[
            "Run 'gcloud compute networks list' (read-only) to confirm only custom-mode VPCs remain active.",
            "Re-run CloudChangeGuard scan to verify CCG-NET-002 is resolved.",
        ],
        terraform_builder=_build_net_002_terraform,
    ),
    "CCG-STR-001": RemediationTemplate(
        title="Enable Uniform Bucket-Level Access on Cloud Storage Bucket",
        why_it_matters=(
            "When Uniform Bucket-Level Access is disabled, legacy object-level ACLs remain active "
            "and can grant unexpected access outside centralized IAM policies."
        ),
        recommended_remediation=(
            "Audit any legacy bucket/object ACLs, migrate required access into bucket IAM bindings, "
            "and enable uniform_bucket_level_access = true."
        ),
        expected_improvement=(
            "Enforces a single, auditable IAM permission model across all objects in the bucket."
        ),
        verification_instructions=[
            "Run 'gcloud storage buckets describe gs://<BUCKET_NAME> --format=\"value(iamConfiguration.uniformBucketLevelAccess.enabled)\"' (read-only) and verify True.",
            "Re-run CloudChangeGuard scan to verify CCG-STR-001 clears.",
        ],
        terraform_builder=_build_str_001_terraform,
    ),
    "CCG-STR-002": RemediationTemplate(
        title="Enforce Public Access Prevention on Cloud Storage Bucket",
        why_it_matters=(
            "Without enforced Public Access Prevention, a future IAM mistake granting allUsers or "
            "allAuthenticatedUsers could immediately expose bucket data to the internet."
        ),
        recommended_remediation=(
            "Set public_access_prevention = 'enforced' on non-public Cloud Storage buckets (and "
            "optionally enforce via organization policy constraints)."
        ),
        expected_improvement=(
            "Provides a preventative guardrail blocking future public IAM bindings on the bucket."
        ),
        verification_instructions=[
            "Run 'gcloud storage buckets describe gs://<BUCKET_NAME> --format=\"value(iamConfiguration.publicAccessPrevention)\"' (read-only) and verify 'enforced'.",
            "Re-run CloudChangeGuard scan to verify CCG-STR-002 clears.",
        ],
        terraform_builder=_build_str_002_terraform,
    ),
    "CCG-CMP-001": RemediationTemplate(
        title="Remove Unnecessary External IP and Narrow VM Service Account Access",
        why_it_matters=(
            "Combining a public IP with the broad cloud-platform OAuth scope or default Compute "
            "Engine service account expands both external attack surface and post-compromise blast radius."
        ),
        recommended_remediation=(
            "Remove external access_config entries in favor of Cloud NAT and IAP tunneling, attach "
            "a dedicated per-workload service account with least-privilege IAM roles, and avoid the "
            "broad cloud-platform OAuth scope where narrower scopes suffice."
        ),
        expected_improvement=(
            "Reduces direct internet reachability and constrains IAM permissions available from VM metadata."
        ),
        verification_instructions=[
            "Run 'gcloud compute instances describe <INSTANCE_NAME> --zone <GCP_ZONE>' (read-only) to confirm external natIP is absent and dedicated service account scopes are minimal.",
            "Re-run CloudChangeGuard Security Findings and Attack Paths scans.",
        ],
        terraform_builder=_build_cmp_001_terraform,
    ),
}


def _make_recommendation_id(finding_id: str, affected_resource: str) -> str:
    digest = hashlib.sha1(
        f"{finding_id}:{affected_resource}".encode("utf-8")
    ).hexdigest()[:8]
    return f"REC-{finding_id}-{digest}"


def _extract_missing_information(finding: SecurityFinding) -> List[str]:
    missing: List[str] = []
    ev = finding.evidence or {}
    if isinstance(ev.get("missing_fields"), list):
        missing.extend(str(item) for item in ev["missing_fields"])
    if ev.get("missing_data"):
        missing.append(str(ev["missing_data"]))
    if isinstance(ev.get("permission_gaps"), list):
        missing.extend(str(item) for item in ev["permission_gaps"])
    if not missing:
        missing.append(
            "Required GCP resource configuration attributes or IAM policy telemetry were unavailable."
        )
    return missing


def build_recommendation_for_finding(
    finding: SecurityFinding,
    remediation_status: RemediationStatus = RemediationStatus.OPEN,
    verified_resolved_at: Optional[Any] = None,
) -> SecurityRecommendation:
    """Map a single Phase 3 SecurityFinding into a SecurityRecommendation."""
    rec_id = _make_recommendation_id(finding.rule_id, finding.affected_resource)
    template = REMEDIATION_CATALOG.get(finding.rule_id)

    if finding.status == FindingStatus.INSUFFICIENT_DATA:
        missing_info = _extract_missing_information(finding)
        return SecurityRecommendation(
            recommendation_id=rec_id,
            finding_id=finding.rule_id,
            title=f"Collect Required Telemetry Before Remediating ({finding.rule_id})",
            severity=finding.severity,
            finding_status=finding.status,
            remediation_status=remediation_status,
            category=finding.category,
            affected_resource=finding.affected_resource,
            resource_type=finding.asset_type,
            problem_explanation=finding.explanation,
            why_it_matters=(
                "A definitive configuration fix cannot be recommended without verified resource "
                "attributes or IAM policy visibility; guessing could misconfigure production workloads."
            ),
            recommended_remediation=(
                "Collect the missing read-only Cloud Asset Inventory attributes or grant "
                "roles/cloudasset.viewer so CloudChangeGuard can verify whether a misconfiguration exists."
            ),
            expected_improvement=(
                "Eliminates blind spots and enables accurate verification before making changes."
            ),
            verification_instructions=[
                "Verify Cloud Asset Inventory collection returns full versionedResources and IAM policy data.",
                "Re-run CloudChangeGuard scan to replace INSUFFICIENT_DATA with a verified finding or clean pass.",
            ],
            missing_information=missing_info,
            terraform_example=None,
            evidence=finding.evidence,
            verified_resolved_at=verified_resolved_at,
        )

    if template is None:
        return SecurityRecommendation(
            recommendation_id=rec_id,
            finding_id=finding.rule_id,
            title=finding.title,
            severity=finding.severity,
            finding_status=finding.status,
            remediation_status=remediation_status,
            category=finding.category,
            affected_resource=finding.affected_resource,
            resource_type=finding.asset_type,
            problem_explanation=finding.explanation,
            why_it_matters=(
                "Observed configuration violates a CloudChangeGuard security check and may increase "
                "unauthorized access or blast-radius risk."
            ),
            recommended_remediation=finding.remediation,
            expected_improvement=(
                "Reduces exposure or privilege scope associated with this finding."
            ),
            verification_instructions=[
                "Inspect the affected resource configuration in read-only mode after applying changes.",
                f"Re-run CloudChangeGuard scan and confirm {finding.rule_id} clears.",
            ],
            missing_information=[],
            terraform_example=None,
            evidence=finding.evidence,
            verified_resolved_at=verified_resolved_at,
        )

    tf_snippet = (
        template.terraform_builder(finding)
        if template.terraform_builder is not None
        else None
    )

    return SecurityRecommendation(
        recommendation_id=rec_id,
        finding_id=finding.rule_id,
        title=template.title,
        severity=finding.severity,
        finding_status=finding.status,
        remediation_status=remediation_status,
        category=finding.category,
        affected_resource=finding.affected_resource,
        resource_type=finding.asset_type,
        problem_explanation=finding.explanation,
        why_it_matters=template.why_it_matters,
        recommended_remediation=template.recommended_remediation,
        expected_improvement=template.expected_improvement,
        verification_instructions=list(template.verification_instructions),
        missing_information=[],
        terraform_example=tf_snippet,
        evidence=finding.evidence,
        verified_resolved_at=verified_resolved_at,
    )


def generate_recommendations_from_scan(
    scan: SecurityScanResponse,
    track_history: bool = True,
    settings: Optional[Settings] = None,
) -> RecommendationsResponse:
    """Convert a SecurityScanResponse into typed remediation guidance without mock data."""
    current_map: Dict[Tuple[str, str], SecurityFinding] = {
        (f.rule_id, f.affected_resource): f for f in scan.findings
    }

    recommendations: List[SecurityRecommendation] = [
        build_recommendation_for_finding(
            finding=finding,
            remediation_status=RemediationStatus.OPEN,
        )
        for finding in scan.findings
    ]

    seen_resolved_keys: set[Tuple[str, str]] = set()
    previous_map = _PREVIOUS_SCAN_FINDINGS.get(scan.project_id, {})
    for key, prev_finding in previous_map.items():
        if key not in current_map and prev_finding.status == FindingStatus.CONFIRMED:
            seen_resolved_keys.add(key)
            recommendations.append(
                build_recommendation_for_finding(
                    finding=prev_finding,
                    remediation_status=RemediationStatus.RESOLVED,
                    verified_resolved_at=scan.scan_timestamp,
                )
            )

    db_persisted = False
    if settings is not None:
        from sqlalchemy import select
        from app.db.models import SecurityFindingRecord
        from app.db.session import database_session, is_database_configured

        if is_database_configured(settings):
            db_persisted = True
            with database_session(settings) as session:
                resolved_rows = list(
                    session.scalars(
                        select(SecurityFindingRecord).where(
                            SecurityFindingRecord.project_id == scan.project_id,
                            SecurityFindingRecord.status == "RESOLVED",
                        )
                    ).all()
                )
                for row in resolved_rows:
                    key = (row.rule_id, row.affected_resource)
                    if key in current_map or key in seen_resolved_keys:
                        continue
                    if row.finding_status != FindingStatus.CONFIRMED.value:
                        continue
                    seen_resolved_keys.add(key)
                    finding_obj = SecurityFinding(
                        rule_id=row.rule_id,
                        title=row.title,
                        category=row.category,
                        severity=FindingSeverity(row.severity),
                        status=FindingStatus(row.finding_status),
                        risk_classification=row.risk_classification,
                        affected_resource=row.affected_resource,
                        asset_type=row.asset_type,
                        evidence=dict(row.evidence or {}),
                        explanation=row.explanation,
                        remediation=row.remediation,
                    )
                    recommendations.append(
                        build_recommendation_for_finding(
                            finding=finding_obj,
                            remediation_status=RemediationStatus.RESOLVED,
                            verified_resolved_at=row.resolved_at or scan.scan_timestamp,
                        )
                    )

    if track_history:
        _PREVIOUS_SCAN_FINDINGS[scan.project_id] = current_map

    recommendations.sort(
        key=lambda rec: (
            0 if rec.remediation_status == RemediationStatus.OPEN else 1,
            SEVERITY_ORDER.get(rec.severity, 99),
            rec.finding_id,
            rec.affected_resource,
        )
    )

    sev_counts = {sev.value: 0 for sev in FindingSeverity}
    status_counts = {st.value: 0 for st in RemediationStatus}

    for rec in recommendations:
        status_counts[rec.remediation_status.value] += 1
        if rec.remediation_status != RemediationStatus.RESOLVED:
            sev_counts[rec.severity.value] += 1

    summary = RecommendationSummary(
        total_recommendations=len(recommendations),
        open_count=status_counts[RemediationStatus.OPEN.value],
        in_progress_count=status_counts[RemediationStatus.IN_PROGRESS.value],
        resolved_count=status_counts[RemediationStatus.RESOLVED.value],
        critical_count=sev_counts[FindingSeverity.CRITICAL.value],
        high_count=sev_counts[FindingSeverity.HIGH.value],
        medium_count=sev_counts[FindingSeverity.MEDIUM.value],
        low_count=sev_counts[FindingSeverity.LOW.value],
        info_count=sev_counts[FindingSeverity.INFO.value],
    )

    return RecommendationsResponse(
        project_id=scan.project_id,
        mode=scan.mode,
        generated_at=scan.scan_timestamp,
        collection_timestamp=scan.collection_timestamp,
        cache_status=scan.cache_status,
        resources_scanned=scan.resources_scanned,
        iam_policies_scanned=scan.iam_policies_scanned,
        summary=summary,
        status_tracking_note=(
            "Remediation statuses are persisted in PostgreSQL security_findings and verified "
            "across live scans. Findings are marked RESOLVED only when a complete subsequent "
            "scan confirms they are no longer present."
            if db_persisted
            else "Remediation statuses reflect live security scan verification in the current "
            "server session. Findings are marked RESOLVED only when a subsequent scan "
            "confirms they are no longer present."
        ),
        permission_gaps=scan.permission_gaps,
        recommendations=recommendations,
    )


def get_recommendations(settings: Settings, refresh: bool = False) -> RecommendationsResponse:
    """Run read-only security scan via Phase 3 service and build recommendations."""
    scan = run_security_scan(settings=settings, refresh=refresh)
    return generate_recommendations_from_scan(scan=scan, track_history=True, settings=settings)
