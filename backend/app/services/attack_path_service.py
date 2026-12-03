"""Phase 4 NetworkX-based Attack-Path Analysis service."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx

from app.core.config import Settings
from app.schemas.attack_path import (
    AttackGraphPayload,
    AttackPath,
    AttackPathResponse,
    AttackPathStep,
    ClassificationCounts,
    GraphEdge,
    GraphNode,
    PathClassification,
    ScoreBreakdown,
)
from app.schemas.security import (
    DetailedAssetResource,
    FindingSeverity,
    IamPolicyRecord,
    SecurityCollectionSnapshot,
    SeverityCounts,
)
from app.services.gcp_inventory_service import collect_security_snapshot
from app.services.security_rules import (
    CLOUD_PLATFORM_SCOPE,
    PUBLIC_CIDRS,
    _find_exposed_firewall_entries,
)

INTERNET_NODE_ID = "exposure:internet"
GOOGLE_AUTH_NODE_ID = "exposure:google_authenticated"

HIGH_PRIVILEGE_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.securityAdmin",
    "roles/resourcemanager.projectIamAdmin",
}

SENSITIVE_ADMIN_KEYWORDS = ("admin", "owner", "editor")

SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

CLASSIFICATION_RANK = {
    PathClassification.CONFIRMED: 0,
    PathClassification.POTENTIAL: 1,
    PathClassification.INCOMPLETE: 2,
}


def _normalize_network_suffix(network_value: Optional[str]) -> Optional[str]:
    """Extract canonical VPC network path suffix like 'global/networks/default'."""
    if not network_value:
        return None
    cleaned = str(network_value).strip()
    marker = "/global/networks/"
    if marker in cleaned:
        return "global/networks/" + cleaned.split(marker, 1)[1].strip("/")
    if cleaned.startswith("global/networks/"):
        return cleaned.strip("/")
    return cleaned.rstrip("/").split("/")[-1]


def _extract_vm_tags(vm: DetailedAssetResource) -> Set[str]:
    """Collect network tags from DetailedAssetResource.network_tags or attributes.tags."""
    tags = set(vm.network_tags or [])
    raw_tags = vm.attributes.get("tags")
    if isinstance(raw_tags, dict):
        for item in raw_tags.get("items") or []:
            tags.add(str(item))
    elif isinstance(raw_tags, list):
        for item in raw_tags:
            tags.add(str(item))
    return tags


def _extract_vm_service_accounts(vm: DetailedAssetResource) -> List[Dict[str, Any]]:
    """Return normalized service account dicts attached to a VM."""
    result: List[Dict[str, Any]] = []
    for sa in vm.attributes.get("serviceAccounts") or []:
        if not isinstance(sa, dict):
            continue
        email = sa.get("email")
        if email:
            result.append(
                {
                    "email": str(email),
                    "scopes": [str(s) for s in (sa.get("scopes") or [])],
                }
            )
    return result


def _extract_vm_networks(vm: DetailedAssetResource) -> List[Dict[str, Any]]:
    """Return VM network interface summaries including external accessConfigs."""
    interfaces: List[Dict[str, Any]] = []
    for iface in vm.attributes.get("networkInterfaces") or []:
        if not isinstance(iface, dict):
            continue
        external_configs = []
        for ac in iface.get("accessConfigs") or []:
            if not isinstance(ac, dict):
                continue
            if ac.get("natIP") or ac.get("type") == "ONE_TO_ONE_NAT":
                external_configs.append(
                    {
                        "type": ac.get("type"),
                        "natIP": ac.get("natIP"),
                    }
                )
        interfaces.append(
            {
                "network": iface.get("network"),
                "network_suffix": _normalize_network_suffix(iface.get("network")),
                "external_configs": external_configs,
            }
        )
    return interfaces


def _firewall_matches_vm(
    fw: DetailedAssetResource,
    vm_networks: Set[str],
    vm_tags: Set[str],
    vm_sa_emails: Set[str],
) -> Tuple[bool, str]:
    """Check whether a firewall rule's network and target selectors apply to the VM."""
    attrs = fw.attributes
    fw_net = _normalize_network_suffix(attrs.get("network"))
    if not fw_net or fw_net not in vm_networks:
        return False, "network_mismatch"

    target_tags = {str(t) for t in (attrs.get("targetTags") or [])}
    target_sas = {str(s) for s in (attrs.get("targetServiceAccounts") or [])}

    if target_tags and not (target_tags & vm_tags):
        return False, "target_tags_mismatch"
    if target_sas and not (target_sas & vm_sa_emails):
        return False, "target_sa_mismatch"

    if target_tags:
        return True, f"matched targetTags {sorted(target_tags & vm_tags)}"
    if target_sas:
        return True, f"matched targetServiceAccounts {sorted(target_sas & vm_sa_emails)}"
    return True, "network-wide target (no targetTags/targetServiceAccounts restriction)"


def _ports_covered_by_deny(allow_entry: Dict[str, Any], denied_rules: List[Any]) -> bool:
    """Return True if denied_rules clearly block the protocol/ports in allow_entry."""
    allow_proto = str(allow_entry.get("IPProtocol", "")).lower()
    allow_ports = set(str(p) for p in (allow_entry.get("ports") or []))

    for deny_entry in denied_rules:
        if not isinstance(deny_entry, dict):
            continue
        deny_proto = str(deny_entry.get("IPProtocol", "")).lower()
        deny_ports = deny_entry.get("ports") or []

        if deny_proto in {"all", "-1"}:
            return True
        if deny_proto == allow_proto:
            if not deny_ports:
                return True
            deny_port_set = {str(p) for p in deny_ports}
            if "0-65535" in deny_port_set:
                return True
            if allow_ports and allow_ports.issubset(deny_port_set):
                return True
    return False


def _evaluate_vm_internet_ingress(
    vm: DetailedAssetResource,
    firewalls: List[DetailedAssetResource],
) -> Dict[str, Any]:
    """Determine effective public ingress reachability to a VM considering priority & deny rules."""
    interfaces = _extract_vm_networks(vm)
    vm_networks = {
        iface["network_suffix"] for iface in interfaces if iface["network_suffix"]
    }
    external_ips = [
        cfg
        for iface in interfaces
        for cfg in iface["external_configs"]
    ]
    vm_tags = _extract_vm_tags(vm)
    vm_sa_emails = {sa["email"] for sa in _extract_vm_service_accounts(vm)}

    # External IP alone must never establish internet reachability.
    if not firewalls:
        if external_ips:
            return {
                "status": "INCOMPLETE",
                "missing_evidence": [
                    "No compute.googleapis.com/Firewall rules observed to establish effective ingress policy"
                ],
                "external_configs": external_ips,
            }
        return {"status": "NONE"}

    applicable_allows: List[Tuple[int, DetailedAssetResource, List[Dict[str, Any]], List[str], str]] = []
    applicable_denies: List[Tuple[Optional[int], DetailedAssetResource, List[Any], List[str]]] = []
    ambiguous_missing: List[str] = []

    for fw in firewalls:
        attrs = fw.attributes
        if attrs.get("disabled") is True:
            continue
        direction = attrs.get("direction")
        if direction is not None and str(direction).upper() != "INGRESS":
            continue

        matches, match_reason = _firewall_matches_vm(
            fw, vm_networks=vm_networks, vm_tags=vm_tags, vm_sa_emails=vm_sa_emails
        )
        if not matches:
            continue

        source_ranges = attrs.get("sourceRanges")
        priority = attrs.get("priority")
        allowed = attrs.get("allowed")
        denied = attrs.get("denied")

        if direction is None or source_ranges is None or (allowed is None and denied is None):
            ambiguous_missing.append(
                f"Firewall {fw.name} is missing direction, sourceRanges, or allowed/denied rules"
            )
            continue

        public_ranges = [str(r) for r in source_ranges if str(r) in PUBLIC_CIDRS]
        if not public_ranges:
            continue

        if priority is None:
            ambiguous_missing.append(
                f"Firewall {fw.name} is missing 'priority', so effective policy precedence cannot be established"
            )
            continue

        try:
            prio_int = int(priority)
        except (TypeError, ValueError):
            ambiguous_missing.append(f"Firewall {fw.name} has non-numeric priority '{priority}'")
            continue

        if denied:
            applicable_denies.append((prio_int, fw, denied, public_ranges))
        if allowed:
            exposed = _find_exposed_firewall_entries(allowed)
            if exposed:
                applicable_allows.append((prio_int, fw, exposed, public_ranges, match_reason))

    if ambiguous_missing:
        return {
            "status": "INCOMPLETE",
            "missing_evidence": ambiguous_missing,
            "external_configs": external_ips,
        }

    # Check if an applicable ALLOW survives all higher/equal-precedence DENY rules.
    effective_allows: List[Dict[str, Any]] = []
    blocked_by_deny: List[Dict[str, Any]] = []

    for allow_prio, allow_fw, exposed_entries, pub_ranges, match_reason in applicable_allows:
        surviving_entries: List[Dict[str, Any]] = []
        blocking_rules: List[str] = []

        for entry in exposed_entries:
            blocked = False
            for deny_prio, deny_fw, denied_rules, _ in applicable_denies:
                if deny_prio is not None and deny_prio <= allow_prio:
                    if _ports_covered_by_deny(entry, denied_rules):
                        blocked = True
                        blocking_rules.append(f"{deny_fw.name} (priority {deny_prio})")
                        break
            if not blocked:
                surviving_entries.append(entry)

        if surviving_entries:
            effective_allows.append(
                {
                    "firewall": allow_fw.name,
                    "priority": allow_prio,
                    "source_ranges": pub_ranges,
                    "exposed_entries": surviving_entries,
                    "target_match": match_reason,
                }
            )
        elif blocking_rules:
            blocked_by_deny.append(
                {
                    "allow_firewall": allow_fw.name,
                    "allow_priority": allow_prio,
                    "blocked_by": blocking_rules,
                }
            )

    if effective_allows:
        return {
            "status": "EFFECTIVE_ALLOW",
            "allows": effective_allows,
            "external_configs": external_ips,
        }

    if blocked_by_deny:
        return {"status": "BLOCKED_BY_DENY", "blocked": blocked_by_deny}

    return {"status": "NONE"}


def _score_to_severity(score: int) -> str:
    if score >= 80:
        return FindingSeverity.CRITICAL.value
    if score >= 60:
        return FindingSeverity.HIGH.value
    if score >= 35:
        return FindingSeverity.MEDIUM.value
    if score >= 1:
        return FindingSeverity.LOW.value
    return FindingSeverity.INFO.value


def _role_privilege_score(role: str) -> int:
    if role in {"roles/owner", "roles/editor"}:
        return 30
    if role in HIGH_PRIVILEGE_ROLES or any(kw in role.lower() for kw in SENSITIVE_ADMIN_KEYWORDS):
        return 24
    return 12


def _target_impact_score(asset_type: str) -> int:
    if asset_type == "cloudresourcemanager.googleapis.com/Project":
        return 20
    if asset_type in {"storage.googleapis.com/Bucket", "compute.googleapis.com/Instance"}:
        return 15
    return 10


def _build_score(exposure: int, privilege: int, reachability: int, impact: int) -> ScoreBreakdown:
    total = min(100, exposure + privilege + reachability + impact)
    return ScoreBreakdown(
        exposure=exposure,
        privilege=privilege,
        reachability=reachability,
        impact=impact,
        total=total,
    )


def _add_node(
    graph: nx.DiGraph,
    node_id: str,
    label: str,
    node_type: str,
    asset_type: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    if not graph.has_node(node_id):
        graph.add_node(
            node_id,
            label=label,
            node_type=node_type,
            asset_type=asset_type,
            metadata=metadata or {},
        )


def _add_edge(
    graph: nx.DiGraph,
    source: str,
    target: str,
    relation: str,
    verified: bool,
    evidence: Dict[str, Any],
    missing_evidence: Optional[List[str]] = None,
) -> None:
    graph.add_edge(
        source,
        target,
        relation=relation,
        verified=verified,
        evidence=evidence,
        missing_evidence=missing_evidence or [],
    )


def _serialize_graph(graph: nx.DiGraph) -> AttackGraphPayload:
    nodes = [
        GraphNode(
            id=node_id,
            label=attrs.get("label", node_id),
            node_type=attrs.get("node_type", "RESOURCE"),
            asset_type=attrs.get("asset_type"),
            metadata=attrs.get("metadata", {}),
        )
        for node_id, attrs in graph.nodes(data=True)
    ]
    edges = [
        GraphEdge(
            id=f"{src}->{dst}:{attrs.get('relation', 'LINK')}",
            source=src,
            target=dst,
            relation=attrs.get("relation", "LINK"),
            verified=bool(attrs.get("verified", False)),
            evidence=attrs.get("evidence", {}),
            missing_evidence=attrs.get("missing_evidence", []),
        )
        for src, dst, attrs in graph.edges(data=True)
    ]
    return AttackGraphPayload(
        node_count=len(nodes),
        edge_count=len(edges),
        nodes=nodes,
        edges=edges,
    )


def _short_resource_label(name: str, display_name: Optional[str] = None) -> str:
    if display_name:
        return display_name
    return name.rstrip("/").split("/")[-1] or name


def analyze_attack_paths(snapshot: SecurityCollectionSnapshot) -> AttackPathResponse:
    """Construct a NetworkX directed graph from snapshot evidence and extract attack paths."""
    graph = nx.DiGraph()
    attack_paths: List[AttackPath] = []
    path_counter = 0

    def next_path_id() -> str:
        nonlocal path_counter
        path_counter += 1
        return f"CCG-AP-{path_counter:03d}"

    # Partition snapshot resources (never include serviceusage.googleapis.com/Service).
    resources_by_name: Dict[str, DetailedAssetResource] = {}
    firewalls: List[DetailedAssetResource] = []
    vms: List[DetailedAssetResource] = []
    buckets: List[DetailedAssetResource] = []
    sa_keys: List[DetailedAssetResource] = []

    for res in snapshot.resources:
        if res.asset_type == "serviceusage.googleapis.com/Service":
            continue
        resources_by_name[res.name] = res
        if res.asset_type == "compute.googleapis.com/Firewall":
            firewalls.append(res)
        elif res.asset_type == "compute.googleapis.com/Instance":
            vms.append(res)
        elif res.asset_type == "storage.googleapis.com/Bucket":
            buckets.append(res)
        elif res.asset_type == "iam.googleapis.com/ServiceAccountKey":
            sa_keys.append(res)

    # Index IAM bindings by member -> list of (role, target_resource, target_asset_type, all_members)
    sa_iam_bindings: Dict[str, List[Tuple[str, str, str]]] = {}
    for policy in snapshot.iam_policies:
        target_node = f"resource:{policy.resource}"
        target_res = resources_by_name.get(policy.resource)
        target_label = _short_resource_label(
            policy.resource, target_res.display_name if target_res else None
        )
        _add_node(
            graph,
            target_node,
            label=target_label,
            node_type="RESOURCE",
            asset_type=policy.asset_type,
        )

        for binding in policy.bindings:
            role_node = f"role:{binding.role}"
            _add_node(
                graph,
                role_node,
                label=binding.role,
                node_type="ROLE",
            )
            _add_edge(
                graph,
                role_node,
                target_node,
                relation="GRANTS_ACCESS_TO",
                verified=True,
                evidence={
                    "role": binding.role,
                    "target_resource": policy.resource,
                    "asset_type": policy.asset_type,
                },
            )
            for member in binding.members:
                if member == "allUsers":
                    principal_node = INTERNET_NODE_ID
                    _add_node(
                        graph,
                        principal_node,
                        label="Internet (allUsers)",
                        node_type="ENTRY",
                    )
                elif member == "allAuthenticatedUsers":
                    principal_node = GOOGLE_AUTH_NODE_ID
                    _add_node(
                        graph,
                        principal_node,
                        label="Any Google-Authenticated User (allAuthenticatedUsers)",
                        node_type="ENTRY",
                    )
                else:
                    principal_node = f"principal:{member}"
                    _add_node(
                        graph,
                        principal_node,
                        label=member,
                        node_type="PRINCIPAL",
                    )

                _add_edge(
                    graph,
                    principal_node,
                    role_node,
                    relation="ASSIGNED_ROLE",
                    verified=True,
                    evidence={
                        "member": member,
                        "role": binding.role,
                        "policy_resource": policy.resource,
                    },
                )

                if member.startswith("serviceAccount:"):
                    sa_email = member.split("serviceAccount:", 1)[1]
                    sa_iam_bindings.setdefault(sa_email, []).append(
                        (binding.role, policy.resource, policy.asset_type)
                    )

    # 1. Permission-gap incomplete IAM path if searchAllIamPolicies was blocked.
    if not snapshot.iam_policies and snapshot.permission_gaps:
        proj_node = f"resource:projects/{snapshot.project_id}"
        _add_node(
            graph,
            proj_node,
            label=snapshot.project_id,
            node_type="RESOURCE",
            asset_type="cloudresourcemanager.googleapis.com/Project",
        )
        attack_paths.append(
            AttackPath(
                path_id=next_path_id(),
                title="IAM Attack-Path Analysis Incomplete Due to Permission Gap",
                scenario_type="IAM_PERMISSION_GAP",
                classification=PathClassification.INCOMPLETE,
                severity=FindingSeverity.INFO.value,
                risk_score=None,
                score_breakdown=None,
                entry_point="unknown",
                target_resource=f"projects/{snapshot.project_id}",
                affected_resources=[f"projects/{snapshot.project_id}"],
                node_sequence=[proj_node],
                steps=[],
                missing_evidence=list(snapshot.permission_gaps),
                explanation=(
                    "IAM policies could not be collected via searchAllIamPolicies, "
                    "so identity-to-resource privilege paths cannot be verified."
                ),
                remediation=(
                    "Grant read-only roles/cloudasset.viewer on the target project "
                    "to evaluate IAM attack paths."
                ),
            )
        )

    # 2. Scenario A: Public Ingress -> Exposed VM -> Service Account -> IAM Permissions -> Target
    for vm in vms:
        vm_node = f"resource:{vm.name}"
        _add_node(
            graph,
            vm_node,
            label=_short_resource_label(vm.name, vm.display_name),
            node_type="RESOURCE",
            asset_type=vm.asset_type,
        )

        attrs = vm.attributes
        if "networkInterfaces" not in attrs or "serviceAccounts" not in attrs:
            missing_vm = [
                f for f in ("networkInterfaces", "serviceAccounts") if f not in attrs
            ]
            attack_paths.append(
                AttackPath(
                    path_id=next_path_id(),
                    title=f"Incomplete Compute Reachability Analysis for {_short_resource_label(vm.name, vm.display_name)}",
                    scenario_type="PUBLIC_INGRESS_TO_VM_TO_IAM",
                    classification=PathClassification.INCOMPLETE,
                    severity=FindingSeverity.INFO.value,
                    risk_score=None,
                    score_breakdown=None,
                    entry_point="unverified",
                    target_resource=vm.name,
                    affected_resources=[vm.name],
                    node_sequence=[vm_node],
                    steps=[],
                    missing_evidence=[
                        f"VM {vm.name} is missing {', '.join(missing_vm)} attributes"
                    ],
                    explanation=(
                        "Compute Engine instance lacks complete networkInterfaces or "
                        "serviceAccounts metadata to verify ingress reachability and identity linkage."
                    ),
                    remediation="Ensure full versionedResources instance attributes are collected.",
                )
            )
            continue

        ingress_eval = _evaluate_vm_internet_ingress(vm, firewalls)
        if ingress_eval["status"] == "INCOMPLETE":
            attack_paths.append(
                AttackPath(
                    path_id=next_path_id(),
                    title=f"Incomplete Public Ingress Verification for {_short_resource_label(vm.name, vm.display_name)}",
                    scenario_type="PUBLIC_INGRESS_TO_VM_TO_IAM",
                    classification=PathClassification.INCOMPLETE,
                    severity=FindingSeverity.INFO.value,
                    risk_score=None,
                    score_breakdown=None,
                    entry_point=INTERNET_NODE_ID,
                    target_resource=vm.name,
                    affected_resources=[vm.name],
                    node_sequence=[vm_node],
                    steps=[],
                    missing_evidence=ingress_eval["missing_evidence"],
                    explanation=(
                        "Effective internet ingress policy could not be established due to "
                        "missing firewall rules or missing firewall priority/rule attributes."
                    ),
                    remediation=(
                        "Ensure compute.googleapis.com/Firewall rules include priority, "
                        "direction, sourceRanges, and allowed/denied specifications."
                    ),
                )
            )
            continue

        if ingress_eval["status"] != "EFFECTIVE_ALLOW":
            # Either blocked by higher-priority deny or no matching public ingress.
            continue

        _add_node(graph, INTERNET_NODE_ID, label="Internet (0.0.0.0/0)", node_type="ENTRY")
        primary_allow = ingress_eval["allows"][0]
        fw_node = f"resource:{primary_allow['firewall']}"
        _add_node(
            graph,
            fw_node,
            label=_short_resource_label(primary_allow["firewall"]),
            node_type="RESOURCE",
            asset_type="compute.googleapis.com/Firewall",
        )
        _add_edge(
            graph,
            INTERNET_NODE_ID,
            fw_node,
            relation="PUBLIC_INGRESS_ALLOWED",
            verified=True,
            evidence={
                "source_ranges": primary_allow["source_ranges"],
                "priority": primary_allow["priority"],
                "exposed_entries": primary_allow["exposed_entries"],
            },
        )
        _add_edge(
            graph,
            fw_node,
            vm_node,
            relation="TARGETS_INSTANCE",
            verified=True,
            evidence={
                "target_match": primary_allow["target_match"],
                "external_configs": ingress_eval["external_configs"],
            },
        )

        attached_sas = _extract_vm_service_accounts(vm)
        for sa in attached_sas:
            sa_email = sa["email"]
            sa_node = f"principal:serviceAccount:{sa_email}"
            _add_node(graph, sa_node, label=f"serviceAccount:{sa_email}", node_type="PRINCIPAL")
            has_broad_scope = CLOUD_PLATFORM_SCOPE in sa["scopes"]
            _add_edge(
                graph,
                vm_node,
                sa_node,
                relation="USES_SERVICE_ACCOUNT",
                verified=True,
                evidence={"email": sa_email, "scopes": sa["scopes"]},
            )

            iam_targets = sa_iam_bindings.get(sa_email, [])
            for role, target_res, target_asset_type in iam_targets:
                if role not in HIGH_PRIVILEGE_ROLES and not any(
                    kw in role.lower() for kw in SENSITIVE_ADMIN_KEYWORDS
                ):
                    continue

                role_node = f"role:{role}"
                target_node = f"resource:{target_res}"
                node_seq = [INTERNET_NODE_ID, fw_node, vm_node, sa_node, role_node, target_node]

                exposure_pts = 30
                priv_pts = _role_privilege_score(role)
                if not has_broad_scope and priv_pts > 20:
                    priv_pts = max(18, priv_pts - 4)
                reach_pts = 14
                impact_pts = _target_impact_score(target_asset_type)
                score = _build_score(exposure_pts, priv_pts, reach_pts, impact_pts)

                steps = [
                    AttackPathStep(
                        step_number=1,
                        source=INTERNET_NODE_ID,
                        target=fw_node,
                        relation="PUBLIC_INGRESS_ALLOWED",
                        verified=True,
                        description=f"Active ingress rule allows {', '.join(primary_allow['source_ranges'])} (priority {primary_allow['priority']})",
                        evidence={
                            "firewall": primary_allow["firewall"],
                            "priority": primary_allow["priority"],
                            "source_ranges": primary_allow["source_ranges"],
                            "exposed_entries": primary_allow["exposed_entries"],
                        },
                    ),
                    AttackPathStep(
                        step_number=2,
                        source=fw_node,
                        target=vm_node,
                        relation="TARGETS_INSTANCE",
                        verified=True,
                        description=f"Firewall targets VM via {primary_allow['target_match']}",
                        evidence={
                            "vm": vm.name,
                            "target_match": primary_allow["target_match"],
                            "external_configs": ingress_eval["external_configs"],
                        },
                    ),
                    AttackPathStep(
                        step_number=3,
                        source=vm_node,
                        target=sa_node,
                        relation="USES_SERVICE_ACCOUNT",
                        verified=True,
                        description=f"VM attaches service account {sa_email}",
                        evidence={"email": sa_email, "scopes": sa["scopes"]},
                    ),
                    AttackPathStep(
                        step_number=4,
                        source=sa_node,
                        target=role_node,
                        relation="ASSIGNED_ROLE",
                        verified=True,
                        description=f"Service account holds {role}",
                        evidence={"role": role, "member": f"serviceAccount:{sa_email}"},
                    ),
                    AttackPathStep(
                        step_number=5,
                        source=role_node,
                        target=target_node,
                        relation="GRANTS_ACCESS_TO",
                        verified=True,
                        description=f"Role grants permissions on {target_res}",
                        evidence={"target_resource": target_res, "asset_type": target_asset_type},
                    ),
                ]

                attack_paths.append(
                    AttackPath(
                        path_id=next_path_id(),
                        title=f"Public Ingress to Exposed VM {_short_resource_label(vm.name, vm.display_name)} to {role}",
                        scenario_type="PUBLIC_INGRESS_TO_VM_TO_IAM",
                        classification=PathClassification.CONFIRMED,
                        severity=_score_to_severity(score.total),
                        risk_score=score.total,
                        score_breakdown=score,
                        entry_point=INTERNET_NODE_ID,
                        target_resource=target_res,
                        affected_resources=[primary_allow["firewall"], vm.name, f"serviceAccount:{sa_email}", target_res],
                        node_sequence=node_seq,
                        steps=steps,
                        missing_evidence=[],
                        explanation=(
                            "Verified configuration relationship chain: an active public ingress "
                            f"firewall rule reaches VM '{_short_resource_label(vm.name, vm.display_name)}', "
                            f"which attaches service account '{sa_email}' holding '{role}' on '{target_res}'. "
                            "This reflects verified configuration reachability, not proof of active exploitation."
                        ),
                        remediation=(
                            "Restrict public firewall sourceRanges or switch to IAP, remove "
                            "unnecessary cloud-platform VM scopes, and replace broad IAM roles "
                            "on the attached service account with least-privilege permissions."
                        ),
                    )
                )

    # 3. Scenario B: Compromised Identity -> Project-Level Owner/Editor Permissions
    for policy in snapshot.iam_policies:
        target_node = f"resource:{policy.resource}"
        for binding in policy.bindings:
            if binding.role not in {"roles/owner", "roles/editor"}:
                continue
            role_node = f"role:{binding.role}"
            for member in binding.members:
                if member in {"allUsers", "allAuthenticatedUsers"}:
                    continue
                principal_node = f"principal:{member}"
                # Conditional on identity compromise -> POTENTIAL (not CONFIRMED external exploit).
                score = _build_score(
                    exposure=10,
                    privilege=_role_privilege_score(binding.role),
                    reachability=8,
                    impact=_target_impact_score(policy.asset_type),
                )
                attack_paths.append(
                    AttackPath(
                        path_id=next_path_id(),
                        title=f"Compromised Identity ({member}) to {binding.role} Access",
                        scenario_type="COMPROMISED_IDENTITY_TO_PRIVILEGED_ROLE",
                        classification=PathClassification.POTENTIAL,
                        severity=_score_to_severity(score.total),
                        risk_score=score.total,
                        score_breakdown=score,
                        entry_point=member,
                        target_resource=policy.resource,
                        affected_resources=[member, policy.resource],
                        node_sequence=[principal_node, role_node, target_node],
                        steps=[
                            AttackPathStep(
                                step_number=1,
                                source=principal_node,
                                target=role_node,
                                relation="ASSIGNED_ROLE",
                                verified=True,
                                description=f"Principal {member} is bound to {binding.role}",
                                evidence={"member": member, "role": binding.role, "policy_resource": policy.resource},
                            ),
                            AttackPathStep(
                                step_number=2,
                                source=role_node,
                                target=target_node,
                                relation="GRANTS_ACCESS_TO",
                                verified=True,
                                description=f"{binding.role} grants broad administrative access to {policy.resource}",
                                evidence={"target_resource": policy.resource, "asset_type": policy.asset_type},
                            ),
                        ],
                        missing_evidence=[],
                        explanation=(
                            f"If identity '{member}' is compromised, its '{binding.role}' binding "
                            f"provides broad administrative control over '{policy.resource}'. "
                            "Classified as POTENTIAL because exploitation depends on identity compromise."
                        ),
                        remediation=(
                            f"Replace primitive role '{binding.role}' with scoped predefined roles, "
                            "enforce MFA / conditional access, and monitor privileged activity."
                        ),
                    )
                )

    # 3b. User-managed SA keys linked to IAM roles -> POTENTIAL credential-compromise path.
    for key_res in sa_keys:
        key_type = key_res.attributes.get("keyType")
        if key_type is None:
            key_node = f"resource:{key_res.name}"
            _add_node(
                graph,
                key_node,
                label=_short_resource_label(key_res.name, key_res.display_name),
                node_type="RESOURCE",
                asset_type=key_res.asset_type,
            )
            attack_paths.append(
                AttackPath(
                    path_id=next_path_id(),
                    title=f"Incomplete Service Account Key Path ({_short_resource_label(key_res.name)})",
                    scenario_type="USER_MANAGED_KEY_TO_IAM",
                    classification=PathClassification.INCOMPLETE,
                    severity=FindingSeverity.INFO.value,
                    risk_score=None,
                    score_breakdown=None,
                    entry_point=key_res.name,
                    target_resource=key_res.name,
                    affected_resources=[key_res.name],
                    node_sequence=[key_node],
                    steps=[],
                    missing_evidence=["keyType attribute missing on ServiceAccountKey asset"],
                    explanation="Cannot determine if service account key is user-managed without keyType.",
                    remediation="Ensure versionedResources attributes are collected for ServiceAccountKey assets.",
                )
            )
            continue

        if str(key_type).upper() != "USER_MANAGED":
            continue

        # Parse parent SA email from //iam.googleapis.com/projects/<p>/serviceAccounts/<sa>/keys/<id>
        if "/serviceAccounts/" not in key_res.name:
            continue
        sa_segment = key_res.name.split("/serviceAccounts/", 1)[1].split("/keys/", 1)[0]
        sa_node = f"principal:serviceAccount:{sa_segment}"
        key_node = f"resource:{key_res.name}"
        _add_node(
            graph,
            key_node,
            label=_short_resource_label(key_res.name, key_res.display_name),
            node_type="RESOURCE",
            asset_type=key_res.asset_type,
        )
        _add_node(graph, sa_node, label=f"serviceAccount:{sa_segment}", node_type="PRINCIPAL")
        _add_edge(
            graph,
            key_node,
            sa_node,
            relation="AUTHENTICATES_AS",
            verified=True,
            evidence={"key_name": key_res.name, "keyType": key_type, "service_account": sa_segment},
        )
        for role, target_res, target_asset_type in sa_iam_bindings.get(sa_segment, []):
            role_node = f"role:{role}"
            target_node = f"resource:{target_res}"
            score = _build_score(
                exposure=14,
                privilege=_role_privilege_score(role),
                reachability=10,
                impact=_target_impact_score(target_asset_type),
            )
            attack_paths.append(
                AttackPath(
                    path_id=next_path_id(),
                    title=f"Leaked User-Managed Key ({sa_segment}) to {role}",
                    scenario_type="USER_MANAGED_KEY_TO_IAM",
                    classification=PathClassification.POTENTIAL,
                    severity=_score_to_severity(score.total),
                    risk_score=score.total,
                    score_breakdown=score,
                    entry_point=key_res.name,
                    target_resource=target_res,
                    affected_resources=[key_res.name, f"serviceAccount:{sa_segment}", target_res],
                    node_sequence=[key_node, sa_node, role_node, target_node],
                    steps=[
                        AttackPathStep(
                            step_number=1,
                            source=key_node,
                            target=sa_node,
                            relation="AUTHENTICATES_AS",
                            verified=True,
                            description=f"User-managed key authenticates as {sa_segment}",
                            evidence={"key_name": key_res.name, "keyType": key_type},
                        ),
                        AttackPathStep(
                            step_number=2,
                            source=sa_node,
                            target=role_node,
                            relation="ASSIGNED_ROLE",
                            verified=True,
                            description=f"Service account holds {role}",
                            evidence={"member": f"serviceAccount:{sa_segment}", "role": role},
                        ),
                        AttackPathStep(
                            step_number=3,
                            source=role_node,
                            target=target_node,
                            relation="GRANTS_ACCESS_TO",
                            verified=True,
                            description=f"Role grants access to {target_res}",
                            evidence={"target_resource": target_res, "asset_type": target_asset_type},
                        ),
                    ],
                    missing_evidence=[],
                    explanation=(
                        f"If static user-managed key '{_short_resource_label(key_res.name)}' is leaked, "
                        f"it grants '{role}' access on '{target_res}'."
                    ),
                    remediation="Delete static user-managed keys and migrate to Workload Identity or ADC.",
                )
            )

    # 4. Scenario C: Public / Google-Authenticated Storage Exposure + Incomplete Legacy ACL paths
    bucket_public_iam_found: Set[str] = set()
    for policy in snapshot.iam_policies:
        if policy.asset_type != "storage.googleapis.com/Bucket":
            continue
        target_node = f"resource:{policy.resource}"
        for binding in policy.bindings:
            role_node = f"role:{binding.role}"
            for member in binding.members:
                if member not in {"allUsers", "allAuthenticatedUsers"}:
                    continue
                bucket_public_iam_found.add(policy.resource)
                is_anonymous = member == "allUsers"
                entry_node = INTERNET_NODE_ID if is_anonymous else GOOGLE_AUTH_NODE_ID
                exposure_pts = 30 if is_anonymous else 22
                priv_pts = _role_privilege_score(binding.role)
                score = _build_score(
                    exposure=exposure_pts,
                    privilege=priv_pts,
                    reachability=20,
                    impact=_target_impact_score(policy.asset_type),
                )
                title_prefix = (
                    "Public Anonymous Storage Access (allUsers)"
                    if is_anonymous
                    else "Google-Authenticated Storage Access (allAuthenticatedUsers)"
                )
                explanation = (
                    f"Bucket IAM policy grants '{binding.role}' to 'allUsers' (anonymous public internet access)."
                    if is_anonymous
                    else (
                        f"Bucket IAM policy grants '{binding.role}' to 'allAuthenticatedUsers', "
                        "allowing access by any Google-authenticated user (non-anonymous, still broadly exposed)."
                    )
                )
                attack_paths.append(
                    AttackPath(
                        path_id=next_path_id(),
                        title=f"{title_prefix} on {_short_resource_label(policy.resource)}",
                        scenario_type="PUBLIC_STORAGE_EXPOSURE",
                        classification=PathClassification.CONFIRMED,
                        severity=_score_to_severity(score.total),
                        risk_score=score.total,
                        score_breakdown=score,
                        entry_point=member,
                        target_resource=policy.resource,
                        affected_resources=[policy.resource],
                        node_sequence=[entry_node, role_node, target_node],
                        steps=[
                            AttackPathStep(
                                step_number=1,
                                source=entry_node,
                                target=role_node,
                                relation="ASSIGNED_ROLE",
                                verified=True,
                                description=f"{member} assigned {binding.role}",
                                evidence={"member": member, "role": binding.role, "policy_resource": policy.resource},
                            ),
                            AttackPathStep(
                                step_number=2,
                                source=role_node,
                                target=target_node,
                                relation="GRANTS_ACCESS_TO",
                                verified=True,
                                description=f"Role grants access to Cloud Storage bucket {policy.resource}",
                                evidence={"target_resource": policy.resource, "asset_type": policy.asset_type},
                            ),
                        ],
                        missing_evidence=[],
                        explanation=explanation,
                        remediation=(
                            f"Remove '{member}' from bucket IAM bindings and enforce "
                            "Public Access Prevention + Uniform Bucket-Level Access."
                        ),
                    )
                )

    for bucket in buckets:
        if bucket.name in bucket_public_iam_found:
            continue
        iam_cfg = bucket.attributes.get("iamConfiguration")
        ubla = iam_cfg.get("uniformBucketLevelAccess") if isinstance(iam_cfg, dict) else None
        ubla_enabled = ubla.get("enabled") if isinstance(ubla, dict) else None

        if not isinstance(iam_cfg, dict) or ubla_enabled is None:
            bucket_node = f"resource:{bucket.name}"
            _add_node(
                graph,
                bucket_node,
                label=_short_resource_label(bucket.name, bucket.display_name),
                node_type="RESOURCE",
                asset_type=bucket.asset_type,
            )
            attack_paths.append(
                AttackPath(
                    path_id=next_path_id(),
                    title=f"Incomplete Storage Exposure Check for {_short_resource_label(bucket.name, bucket.display_name)}",
                    scenario_type="PUBLIC_STORAGE_EXPOSURE",
                    classification=PathClassification.INCOMPLETE,
                    severity=FindingSeverity.INFO.value,
                    risk_score=None,
                    score_breakdown=None,
                    entry_point="unverified",
                    target_resource=bucket.name,
                    affected_resources=[bucket.name],
                    node_sequence=[bucket_node],
                    steps=[],
                    missing_evidence=[
                        "Bucket iamConfiguration.uniformBucketLevelAccess metadata unavailable"
                    ],
                    explanation=(
                        "Bucket access configuration is incomplete, so public or legacy ACL "
                        "exposure cannot be confirmed."
                    ),
                    remediation="Collect full versionedResources attributes for Cloud Storage buckets.",
                )
            )
        elif ubla_enabled is False:
            bucket_node = f"resource:{bucket.name}"
            _add_node(
                graph,
                bucket_node,
                label=_short_resource_label(bucket.name, bucket.display_name),
                node_type="RESOURCE",
                asset_type=bucket.asset_type,
            )
            attack_paths.append(
                AttackPath(
                    path_id=next_path_id(),
                    title=f"Unverified Legacy ACL Exposure on {_short_resource_label(bucket.name, bucket.display_name)}",
                    scenario_type="PUBLIC_STORAGE_EXPOSURE",
                    classification=PathClassification.INCOMPLETE,
                    severity=FindingSeverity.INFO.value,
                    risk_score=None,
                    score_breakdown=None,
                    entry_point="unverified",
                    target_resource=bucket.name,
                    affected_resources=[bucket.name],
                    node_sequence=[bucket_node],
                    steps=[],
                    missing_evidence=[
                        "uniformBucketLevelAccess.enabled is False; Cloud Asset Inventory searchAllIamPolicies does not inspect legacy Cloud Storage object/bucket ACLs"
                    ],
                    explanation=(
                        "No public IAM binding was found, but Uniform Bucket-Level Access is disabled, "
                        "meaning legacy ACL exposure cannot be ruled out without Cloud Storage ACL inspection."
                    ),
                    remediation="Enable Uniform Bucket-Level Access and enforce Public Access Prevention.",
                )
            )

    attack_paths.sort(
        key=lambda p: (
            CLASSIFICATION_RANK.get(p.classification, 99),
            SEVERITY_RANK.get(p.severity, 99),
            -(p.risk_score or 0),
            p.path_id,
        )
    )

    cls_counts = {c.value: 0 for c in PathClassification}
    sev_counts = {s.value: 0 for s in FindingSeverity}
    for path in attack_paths:
        cls_counts[path.classification.value] += 1
        sev_counts[path.severity] += 1

    return AttackPathResponse(
        project_id=snapshot.project_id,
        mode=snapshot.mode,
        analysis_timestamp=datetime.now(timezone.utc),
        collection_timestamp=snapshot.collection_timestamp,
        cache_status=snapshot.cache_status,
        resources_analyzed=len(snapshot.resources),
        iam_policies_analyzed=len(snapshot.iam_policies),
        classification_counts=ClassificationCounts(**cls_counts),
        severity_counts=SeverityCounts(**sev_counts),
        permission_gaps=snapshot.permission_gaps,
        graph=_serialize_graph(graph),
        attack_paths=attack_paths,
    )


def run_attack_path_analysis(settings: Settings, refresh: bool = False) -> AttackPathResponse:
    """Collect read-only GCP snapshot, run NetworkX attack-path analysis, and persist."""
    snapshot = collect_security_snapshot(settings=settings, refresh=refresh)
    result = analyze_attack_paths(snapshot=snapshot)

    from app.db.session import is_database_configured

    if is_database_configured(settings):
        from app.services.security_scan_service import evaluate_security_snapshot
        from app.services.snapshot_comparison_service import (
            persist_attack_paths_for_cached_snapshot,
            persist_security_snapshot_scan,
        )

        if snapshot.cache_status in {"miss", "bypassed"}:
            scan_response = evaluate_security_snapshot(snapshot=snapshot)
            persist_security_snapshot_scan(
                settings=settings,
                snapshot=snapshot,
                scan_response=scan_response,
                attack_path_response=result,
                is_complete_scan=True,
            )
        else:
            persist_attack_paths_for_cached_snapshot(
                settings=settings,
                snapshot=snapshot,
                attack_path_response=result,
            )

    return result
