"""Terraform 'show -json' plan parser with sensitive-field redaction and GCP mappings."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from app.core.exceptions import GCPInventoryError
from app.schemas.change_analysis import ChangeAction, ParsedResourceChange
from app.schemas.security import DetailedAssetResource, IamBindingRecord, IamPolicyRecord

REDACTED_SENTINEL = "[SENSITIVE_REDACTED]"

TERRAFORM_TO_GCP_ASSET_TYPE: Dict[str, str] = {
    "google_compute_firewall": "compute.googleapis.com/Firewall",
    "google_compute_instance": "compute.googleapis.com/Instance",
    "google_compute_network": "compute.googleapis.com/Network",
    "google_storage_bucket": "storage.googleapis.com/Bucket",
    "google_service_account_key": "iam.googleapis.com/ServiceAccountKey",
    "google_project_iam_member": "cloudresourcemanager.googleapis.com/Project",
    "google_project_iam_binding": "cloudresourcemanager.googleapis.com/Project",
    "google_project_iam_policy": "cloudresourcemanager.googleapis.com/Project",
    "google_storage_bucket_iam_member": "storage.googleapis.com/Bucket",
    "google_storage_bucket_iam_binding": "storage.googleapis.com/Bucket",
    "google_storage_bucket_iam_policy": "storage.googleapis.com/Bucket",
}

SECURITY_RELEVANT_UNKNOWN_KEYS = {
    "source_ranges",
    "allow",
    "deny",
    "priority",
    "direction",
    "disabled",
    "network",
    "target_tags",
    "target_service_accounts",
    "network_interface",
    "service_account",
    "uniform_bucket_level_access",
    "public_access_prevention",
    "role",
    "member",
    "members",
    "policy_data",
}


@dataclass
class ParsedTerraformPlan:
    """Intermediate representation of a validated, redacted Terraform plan."""

    terraform_version: Optional[str]
    format_version: Optional[str]
    inferred_project_id: Optional[str]
    resource_changes: List[ParsedResourceChange] = field(default_factory=list)
    prior_state_resources: List[Dict[str, Any]] = field(default_factory=list)


def _classify_actions(actions: Any) -> ChangeAction:
    if not isinstance(actions, list):
        return ChangeAction.NO_OP
    normalized = [str(a).lower() for a in actions]
    if normalized == ["create"]:
        return ChangeAction.ADDED
    if normalized == ["update"]:
        return ChangeAction.MODIFIED
    if normalized == ["delete"]:
        return ChangeAction.DELETED
    if set(normalized) == {"delete", "create"}:
        return ChangeAction.REPLACED
    return ChangeAction.NO_OP


def _redact_with_mask(
    value: Any,
    mask: Any,
    prefix: str = "",
    recorded_fields: Optional[List[str]] = None,
) -> Any:
    """Recursively mask sensitive fields without mutating the input."""
    if recorded_fields is None:
        recorded_fields = []

    if mask is True:
        if prefix:
            recorded_fields.append(prefix)
        return REDACTED_SENTINEL

    if isinstance(mask, dict) and isinstance(value, dict):
        result: Dict[str, Any] = {}
        for k, v in value.items():
            child_prefix = f"{prefix}.{k}" if prefix else str(k)
            if k in mask:
                result[k] = _redact_with_mask(v, mask[k], child_prefix, recorded_fields)
            else:
                result[k] = _redact_with_mask(v, False, child_prefix, recorded_fields)
        return result

    if isinstance(mask, list) and isinstance(value, list):
        result_list = []
        for idx, item in enumerate(value):
            child_prefix = f"{prefix}[{idx}]"
            item_mask = mask[idx] if idx < len(mask) else False
            result_list.append(
                _redact_with_mask(item, item_mask, child_prefix, recorded_fields)
            )
        return result_list

    if isinstance(value, dict):
        return {
            k: _redact_with_mask(
                v, False, f"{prefix}.{k}" if prefix else str(k), recorded_fields
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            _redact_with_mask(item, False, f"{prefix}[{idx}]", recorded_fields)
            for idx, item in enumerate(value)
        ]
    return value


def _extract_unknown_paths(unknown_mask: Any, prefix: str = "") -> List[str]:
    """Collect dotted paths where after_unknown is True."""
    paths: List[str] = []
    if unknown_mask is True:
        if prefix:
            paths.append(prefix)
        return paths
    if isinstance(unknown_mask, dict):
        for k, v in unknown_mask.items():
            child = f"{prefix}.{k}" if prefix else str(k)
            paths.extend(_extract_unknown_paths(v, child))
    elif isinstance(unknown_mask, list):
        for idx, item in enumerate(unknown_mask):
            child = f"{prefix}[{idx}]"
            paths.extend(_extract_unknown_paths(item, child))
    return paths


def _has_unknown_prefix(unknown_fields: List[str], root_key: str) -> bool:
    for path in unknown_fields:
        if path == root_key or path.startswith(f"{root_key}.") or path.startswith(f"{root_key}["):
            return True
    return False


def _infer_resource_id(
    resource_type: str,
    tf_name: str,
    config: Optional[Dict[str, Any]],
    default_project: str,
) -> Optional[str]:
    cfg = config or {}
    proj = str(cfg.get("project") or default_project or "unknown-project")
    name_val = str(cfg.get("name") or tf_name)

    if resource_type == "google_compute_firewall":
        return f"//compute.googleapis.com/projects/{proj}/global/firewalls/{name_val}"
    if resource_type == "google_compute_network":
        return f"//compute.googleapis.com/projects/{proj}/global/networks/{name_val}"
    if resource_type == "google_compute_instance":
        zone = str(cfg.get("zone") or "us-central1-a")
        return f"//compute.googleapis.com/projects/{proj}/zones/{zone}/instances/{name_val}"
    if resource_type == "google_storage_bucket":
        return f"//storage.googleapis.com/{name_val}"
    if resource_type == "google_service_account_key":
        sa_id = str(cfg.get("service_account_id") or f"unknown@{proj}.iam.gserviceaccount.com")
        if "/" in sa_id:
            sa_id = sa_id.rstrip("/").split("/")[-1]
        return f"//iam.googleapis.com/projects/{proj}/serviceAccounts/{sa_id}/keys/{tf_name}"
    if resource_type.startswith("google_project_iam_"):
        return f"//cloudresourcemanager.googleapis.com/projects/{proj}"
    if resource_type.startswith("google_storage_bucket_iam_"):
        bucket = str(cfg.get("bucket") or tf_name)
        if bucket.startswith("b/"):
            bucket = bucket[2:]
        return f"//storage.googleapis.com/{bucket}"
    return None


def _collect_module_resources(module_obj: Any, out: List[Dict[str, Any]]) -> None:
    if not isinstance(module_obj, dict):
        return
    for res in module_obj.get("resources") or []:
        if not isinstance(res, dict):
            continue
        values = res.get("values") or {}
        sensitive_mask = res.get("sensitive_values") or {}
        redacted_values = _redact_with_mask(values, sensitive_mask)
        out.append(
            {
                "address": str(res.get("address") or ""),
                "type": str(res.get("type") or ""),
                "name": str(res.get("name") or ""),
                "values": redacted_values if isinstance(redacted_values, dict) else {},
            }
        )
    for child in module_obj.get("child_modules") or []:
        _collect_module_resources(child, out)


def parse_terraform_plan_json(
    plan: Dict[str, Any],
    default_project_id: str = "",
) -> ParsedTerraformPlan:
    """Validate and parse a 'terraform show -json' document safely."""
    if not isinstance(plan, dict):
        raise GCPInventoryError(
            status_code=400,
            error_code="invalid_terraform_plan",
            detail="Terraform plan payload must be a JSON object.",
        )

    if "resource_changes" not in plan and "planned_values" not in plan:
        raise GCPInventoryError(
            status_code=400,
            error_code="invalid_terraform_plan",
            detail=(
                "Payload does not resemble 'terraform show -json' output: "
                "missing 'resource_changes' and 'planned_values'."
            ),
        )

    raw_changes = plan.get("resource_changes")
    if raw_changes is None:
        raw_changes = []
    if not isinstance(raw_changes, list):
        raise GCPInventoryError(
            status_code=400,
            error_code="invalid_terraform_plan",
            detail="Terraform plan 'resource_changes' field must be an array.",
        )

    inferred_project: Optional[str] = None
    parsed_changes: List[ParsedResourceChange] = []

    for entry in raw_changes:
        if not isinstance(entry, dict):
            raise GCPInventoryError(
                status_code=400,
                error_code="invalid_terraform_plan",
                detail="Each item in 'resource_changes' must be a JSON object.",
            )

        change = entry.get("change")
        if not isinstance(change, dict):
            raise GCPInventoryError(
                status_code=400,
                error_code="invalid_terraform_plan",
                detail=f"Resource change '{entry.get('address', 'unknown')}' is missing 'change' object.",
            )

        address = str(entry.get("address") or "")
        resource_type = str(entry.get("type") or "")
        tf_name = str(entry.get("name") or address)
        action = _classify_actions(change.get("actions"))

        sensitive_fields: List[str] = []
        before_raw = change.get("before")
        after_raw = change.get("after")

        before_redacted = (
            _redact_with_mask(before_raw, change.get("before_sensitive"), "before", sensitive_fields)
            if isinstance(before_raw, dict)
            else None
        )
        after_redacted = (
            _redact_with_mask(after_raw, change.get("after_sensitive"), "after", sensitive_fields)
            if isinstance(after_raw, dict)
            else None
        )
        unknown_fields = _extract_unknown_paths(change.get("after_unknown"))

        for candidate in (after_redacted, before_redacted):
            if isinstance(candidate, dict) and candidate.get("project") and not inferred_project:
                proj_val = str(candidate["project"])
                if proj_val != REDACTED_SENTINEL:
                    inferred_project = proj_val

        effective_proj = inferred_project or default_project_id
        asset_type = TERRAFORM_TO_GCP_ASSET_TYPE.get(resource_type)
        resource_id = _infer_resource_id(
            resource_type=resource_type,
            tf_name=tf_name,
            config=after_redacted if isinstance(after_redacted, dict) else before_redacted,
            default_project=effective_proj,
        )

        parsed_changes.append(
            ParsedResourceChange(
                address=address,
                resource_type=resource_type,
                name=tf_name,
                action=action,
                asset_type=asset_type,
                resource_id=resource_id,
                before=before_redacted,
                after=after_redacted,
                unknown_fields=unknown_fields,
                sensitive_fields=sorted(set(sensitive_fields)),
            )
        )

    prior_resources: List[Dict[str, Any]] = []
    prior_root = (
        plan.get("prior_state", {}).get("values", {}).get("root_module")
        if isinstance(plan.get("prior_state"), dict)
        else None
    )
    if prior_root:
        _collect_module_resources(prior_root, prior_resources)
        for pr in prior_resources:
            if not inferred_project and pr["values"].get("project"):
                inferred_project = str(pr["values"]["project"])

    return ParsedTerraformPlan(
        terraform_version=plan.get("terraform_version"),
        format_version=plan.get("format_version"),
        inferred_project_id=inferred_project or (default_project_id or None),
        resource_changes=parsed_changes,
        prior_state_resources=prior_resources,
    )


def map_terraform_config_to_detailed_asset(
    resource_type: str,
    tf_name: str,
    config: Dict[str, Any],
    default_project: str,
    unknown_fields: Optional[List[str]] = None,
) -> Optional[DetailedAssetResource]:
    """Convert a redacted Terraform resource config dict into DetailedAssetResource."""
    unknown = unknown_fields or []
    asset_type = TERRAFORM_TO_GCP_ASSET_TYPE.get(resource_type)
    if not asset_type or resource_type.startswith("google_project_iam_") or resource_type.startswith("google_storage_bucket_iam_"):
        return None

    resource_id = _infer_resource_id(resource_type, tf_name, config, default_project) or tf_name
    proj = str(config.get("project") or default_project or "unknown-project")
    display_name = str(config.get("name") or tf_name)
    attrs: Dict[str, Any] = {}
    network_tags: List[str] = []

    if resource_type == "google_compute_firewall":
        if not _has_unknown_prefix(unknown, "direction"):
            attrs["direction"] = str(config.get("direction") or "INGRESS")
        if not _has_unknown_prefix(unknown, "disabled"):
            attrs["disabled"] = bool(config.get("disabled", False))
        if not _has_unknown_prefix(unknown, "priority") and "priority" in config:
            attrs["priority"] = config["priority"]
        elif "priority" not in config and not _has_unknown_prefix(unknown, "priority"):
            # Terraform defaults google_compute_firewall priority to 1000 when omitted in config.
            attrs["priority"] = 1000
        if not _has_unknown_prefix(unknown, "network") and config.get("network"):
            net_val = str(config["network"])
            attrs["network"] = (
                net_val
                if "/" in net_val
                else f"projects/{proj}/global/networks/{net_val}"
            )
        if not _has_unknown_prefix(unknown, "source_ranges") and config.get("source_ranges") is not None:
            attrs["sourceRanges"] = list(config["source_ranges"])
        if config.get("target_tags"):
            attrs["targetTags"] = list(config["target_tags"])
        if config.get("target_service_accounts"):
            attrs["targetServiceAccounts"] = list(config["target_service_accounts"])
        if not _has_unknown_prefix(unknown, "allow") and config.get("allow"):
            attrs["allowed"] = [
                {
                    "IPProtocol": item.get("protocol"),
                    **({"ports": list(item["ports"])} if item.get("ports") else {}),
                }
                for item in config["allow"]
                if isinstance(item, dict)
            ]
        if not _has_unknown_prefix(unknown, "deny") and config.get("deny"):
            attrs["denied"] = [
                {
                    "IPProtocol": item.get("protocol"),
                    **({"ports": list(item["ports"])} if item.get("ports") else {}),
                }
                for item in config["deny"]
                if isinstance(item, dict)
            ]

    elif resource_type == "google_compute_instance":
        if config.get("tags"):
            network_tags = [str(t) for t in config["tags"]]
        if not _has_unknown_prefix(unknown, "network_interface") and config.get("network_interface") is not None:
            ifaces = []
            for iface in config["network_interface"]:
                if not isinstance(iface, dict):
                    continue
                net_ref = iface.get("network")
                if net_ref and "/" not in str(net_ref):
                    net_ref = f"projects/{proj}/global/networks/{net_ref}"
                access_configs = []
                for ac in iface.get("access_config") or []:
                    if isinstance(ac, dict):
                        access_configs.append(
                            {
                                "type": "ONE_TO_ONE_NAT",
                                "natIP": ac.get("nat_ip") or "ephemeral-pending",
                            }
                        )
                ifaces.append(
                    {
                        "network": net_ref,
                        **({"accessConfigs": access_configs} if access_configs else {}),
                    }
                )
            attrs["networkInterfaces"] = ifaces
        if not _has_unknown_prefix(unknown, "service_account") and config.get("service_account") is not None:
            sas = []
            for sa in config["service_account"]:
                if isinstance(sa, dict) and sa.get("email"):
                    sas.append(
                        {
                            "email": sa["email"],
                            "scopes": list(sa.get("scopes") or []),
                        }
                    )
            attrs["serviceAccounts"] = sas

    elif resource_type == "google_compute_network":
        if not _has_unknown_prefix(unknown, "auto_create_subnetworks"):
            attrs["autoCreateSubnetworks"] = bool(
                config.get("auto_create_subnetworks", True)
            )

    elif resource_type == "google_storage_bucket":
        iam_cfg: Dict[str, Any] = {}
        if not _has_unknown_prefix(unknown, "uniform_bucket_level_access"):
            ubla_val = config.get("uniform_bucket_level_access")
            if ubla_val is not None:
                iam_cfg["uniformBucketLevelAccess"] = {"enabled": bool(ubla_val)}
        if not _has_unknown_prefix(unknown, "public_access_prevention"):
            pap_val = config.get("public_access_prevention")
            if pap_val is not None:
                iam_cfg["publicAccessPrevention"] = str(pap_val)
        if iam_cfg:
            attrs["iamConfiguration"] = iam_cfg

    elif resource_type == "google_service_account_key":
        if not _has_unknown_prefix(unknown, "key_algorithm"):
            attrs["keyType"] = "USER_MANAGED"
            if config.get("key_algorithm"):
                attrs["keyAlgorithm"] = config["key_algorithm"]

    return DetailedAssetResource(
        name=resource_id,
        display_name=display_name,
        asset_type=asset_type,
        location=str(config.get("location") or config.get("zone") or "global"),
        state="PLANNED",
        project=f"projects/{proj}",
        labels={str(k): str(v) for k, v in (config.get("labels") or {}).items()}
        if isinstance(config.get("labels"), dict)
        else {},
        network_tags=network_tags,
        attributes=attrs,
    )


def extract_terraform_iam_deltas(
    resource_type: str,
    tf_name: str,
    config: Dict[str, Any],
    default_project: str,
    unknown_fields: Optional[List[str]] = None,
) -> Optional[Tuple[str, str, List[IamBindingRecord]]]:
    """Extract (target_resource, asset_type, bindings) from Terraform IAM resources."""
    unknown = unknown_fields or []
    if (
        _has_unknown_prefix(unknown, "role")
        or _has_unknown_prefix(unknown, "member")
        or _has_unknown_prefix(unknown, "members")
    ):
        return None

    asset_type = TERRAFORM_TO_GCP_ASSET_TYPE.get(resource_type)
    if not asset_type:
        return None
    target_resource = _infer_resource_id(resource_type, tf_name, config, default_project)
    if not target_resource:
        return None

    role = config.get("role")
    if resource_type.endswith("_iam_member") and role and config.get("member"):
        return target_resource, asset_type, [
            IamBindingRecord(role=str(role), members=[str(config["member"])])
        ]
    if resource_type.endswith("_iam_binding") and role and isinstance(config.get("members"), list):
        return target_resource, asset_type, [
            IamBindingRecord(
                role=str(role), members=[str(m) for m in config["members"]]
            )
        ]
    return None
