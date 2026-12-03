/**
 * Shared formatting, resource categorization, and identity masking utilities.
 * All masking operates strictly on presentation strings while leaving original
 * backend evidence intact for authorized administrators.
 */

const EMAIL_PATTERN = /\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

export function formatTimestamp(isoString, fallback = "—") {
  if (!isoString) return fallback;
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) return String(isoString);
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatSeverityLabel(severity) {
  const upper = String(severity || "").toUpperCase();
  const labels = {
    CRITICAL: "Critical",
    HIGH: "High",
    MEDIUM: "Medium",
    LOW: "Low",
    INFO: "Informational",
    INFORMATIONAL: "Informational",
  };
  return labels[upper] || (severity ? String(severity) : "Unknown");
}

export function severityBadgeClass(severity) {
  const upper = String(severity || "").toUpperCase();
  const map = {
    CRITICAL: "sev-critical",
    HIGH: "sev-high",
    MEDIUM: "sev-medium",
    LOW: "sev-low",
    INFO: "sev-info",
    INFORMATIONAL: "sev-info",
  };
  return `sev-badge ${map[upper] || "sev-info"}`;
}

export function getShortAssetType(assetType) {
  if (!assetType) return "Unknown";
  const parts = String(assetType).split("/");
  return parts.length > 1 ? parts[parts.length - 1] : String(assetType);
}

export function getResourceCategory(assetType) {
  const lower = String(assetType || "").toLowerCase();
  if (!lower) return "Other";
  if (lower.includes("iam.") || lower.includes("iam") || lower.includes("serviceaccount")) {
    return "IAM & Access";
  }
  if (
    lower.includes("compute.googleapis.com/firewall") ||
    lower.includes("compute.googleapis.com/network") ||
    lower.includes("compute.googleapis.com/subnetwork") ||
    lower.includes("compute.googleapis.com/router") ||
    lower.includes("dns.")
  ) {
    return "Networking";
  }
  if (lower.includes("compute.googleapis.com/")) {
    return "Compute";
  }
  if (lower.includes("storage.googleapis.com/") || lower.includes("sqladmin.") || lower.includes("bigquery.")) {
    return "Storage & Data";
  }
  if (lower.includes("serviceusage.googleapis.com/")) {
    return "Cloud Services";
  }
  if (lower.includes("pubsub.") || lower.includes("logging.") || lower.includes("cloudasset.")) {
    return "Messaging & Monitoring";
  }
  if (lower.includes("cloudresourcemanager.") || lower.includes("cloudbilling.")) {
    return "Project & Governance";
  }
  return "Other";
}

export function getFriendlyResourceName(resourceName, displayName = "") {
  if (displayName && !String(displayName).startsWith("//")) {
    return String(displayName);
  }
  const raw = String(resourceName || displayName || "");
  if (!raw) return "Unnamed Resource";
  const clean = raw.replace(/^\/\/[^/]+\//, "");
  const segments = clean.split("/").filter(Boolean);
  if (segments.length === 0) return raw;
  return segments[segments.length - 1];
}

export function isServiceAccountEmail(email) {
  return String(email || "").toLowerCase().endsWith(".gserviceaccount.com");
}

export function maskEmailAddress(email, isAdminView = false) {
  if (!email) return "";
  const str = String(email).trim();
  if (isAdminView || isServiceAccountEmail(str)) {
    return str;
  }
  const atIndex = str.indexOf("@");
  if (atIndex <= 0) return str;
  const local = str.slice(0, atIndex);
  const domain = str.slice(atIndex + 1);
  if (local.length <= 2) {
    return `${local[0]}***@${domain}`;
  }
  return `${local[0]}***${local[local.length - 1]}@${domain}`;
}

export function maskIdentitiesInText(text, isAdminView = false) {
  if (text === null || text === undefined) return "";
  const str = String(text);
  if (isAdminView) return str;
  return str.replace(EMAIL_PATTERN, (fullMatch) =>
    maskEmailAddress(fullMatch, false)
  );
}

export function maskEvidenceValue(value, isAdminView = false) {
  if (isAdminView || value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return maskIdentitiesInText(value, false);
  }
  if (Array.isArray(value)) {
    return value.map((item) => maskEvidenceValue(item, false));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = maskEvidenceValue(v, false);
    }
    return out;
  }
  return value;
}

export function summarizeEvidence(evidence, isAdminView = false) {
  if (!evidence || typeof evidence !== "object") {
    return [];
  }
  const masked = maskEvidenceValue(evidence, isAdminView);
  const entries = Object.entries(masked);
  if (entries.length === 0) return [];

  return entries.slice(0, 6).map(([key, val]) => {
    const label = key
      .replace(/_/g, " ")
      .replace(/\b\w/g, (ch) => ch.toUpperCase());
    let formattedValue;
    if (val === null || val === undefined || val === "") {
      formattedValue = "Not specified";
    } else if (Array.isArray(val)) {
      formattedValue =
        val.length === 0
          ? "None"
          : val
              .slice(0, 4)
              .map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v)))
              .join(", ") + (val.length > 4 ? ` (+${val.length - 4} more)` : "");
    } else if (typeof val === "object") {
      formattedValue = JSON.stringify(val);
    } else if (typeof val === "boolean") {
      formattedValue = val ? "Yes" : "No";
    } else {
      formattedValue = String(val);
    }
    return { key, label, value: formattedValue };
  });
}
