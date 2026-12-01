import React from "react";
import { Clock, Info } from "lucide-react";

const SECTION_DETAILS = {
  "change-analysis": {
    title: "Change Analysis",
    phase: "Phase 3 & Phase 4 — Terraform Plan Diff",
    summary:
      "Inspect proposed Terraform JSON plans and compare baseline cloud configurations against planned infrastructure changes.",
    plannedCapabilities: [
      "Terraform plan JSON ingestion (read-only analysis only)",
      "Attribute-level diff of IAM, network, and storage modifications",
      "Pre-deployment blast-radius preview",
    ],
  },
  "attack-paths": {
    title: "Attack Paths",
    phase: "Phase 5 — Graph & Attack-Path Modeling",
    summary:
      "NetworkX-powered graph modeling to uncover multi-step lateral movement and privilege escalation chains.",
    plannedCapabilities: [
      "Directed infrastructure and identity graph construction",
      "Shortest-path and exposure-path detection across changed nodes",
      "Interactive graph visualization of newly introduced attack routes",
    ],
  },
  recommendations: {
    title: "Recommendations",
    phase: "Phase 5 & Phase 6 — Remediation Guidance",
    summary:
      "Actionable Terraform and IAM least-privilege remediation steps to eliminate high-risk changes before merge.",
    plannedCapabilities: [
      "Least-privilege IAM role narrowing suggestions",
      "Network ingress restriction and bucket hardening guidance",
      "GitHub Actions PR policy gate feedback",
    ],
  },
  settings: {
    title: "Settings",
    phase: "Phase 1 & Phase 2 — Local Environment Configuration",
    summary:
      "Environment configuration overview for the local API connection and future read-only integration profiles.",
    plannedCapabilities: [
      "Backend API URL managed via VITE_API_BASE_URL environment variable",
      "No real GCP service account keys are stored or requested in Phase 1",
      "CORS and environment flags isolated in backend/.env",
    ],
  },
};

export default function SectionPlaceholderPage({ sectionId, apiBaseUrl }) {
  const details = SECTION_DETAILS[sectionId] || {
    title: "Module Placeholder",
    phase: "Upcoming Phase",
    summary: "This module is scheduled for a future implementation phase.",
    plannedCapabilities: [],
  };

  return (
    <div className="page-stack">
      <div className="card placeholder-card">
        <div className="placeholder-badge">
          <Clock size={14} />
          <span>Phase 1 Placeholder • {details.phase}</span>
        </div>

        <h2 className="placeholder-title">{details.title}</h2>
        <p className="placeholder-summary">{details.summary}</p>

        <div className="placeholder-notice">
          <Info size={16} />
          <span>
            No fabricated metrics or mock cloud telemetry are displayed here.
            GCP connection and analysis engines will be implemented in later
            phases.
          </span>
        </div>

        {details.plannedCapabilities.length > 0 && (
          <div className="placeholder-list-box">
            <h3>Planned Capabilities</h3>
            <ul>
              {details.plannedCapabilities.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </div>
        )}

        {sectionId === "settings" && (
          <div className="placeholder-list-box">
            <h3>Active Local Configuration</h3>
            <p className="config-line">
              Configured API Base URL: <code>{apiBaseUrl}</code>
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
