import React, { useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import CopyButton from "../components/CopyButton";
import TechnicalEvidencePanel from "../components/TechnicalEvidencePanel";
import {
  formatSeverityLabel,
  formatTimestamp,
  getFriendlyResourceName,
  getShortAssetType,
  maskIdentitiesInText,
  severityBadgeClass,
} from "../utils/formatters";

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const CATEGORY_OPTIONS = ["ALL", "IAM", "NETWORK", "STORAGE", "COMPUTE"];

export default function SecurityFindingsPage({
  scanResult,
  isLoading,
  errorMessage,
  errorCode,
  onRefresh,
  isAdminView = false,
}) {
  const [selectedSeverity, setSelectedSeverity] = useState("ALL");
  const [selectedCategory, setSelectedCategory] = useState("ALL");
  const [selectedStatus, setSelectedStatus] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");

  const findings = scanResult?.findings || [];
  const severityCounts = scanResult?.severity_counts || {};

  const filteredFindings = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return findings.filter((item) => {
      if (selectedSeverity !== "ALL" && item.severity !== selectedSeverity) {
        return false;
      }
      if (selectedCategory !== "ALL" && item.category !== selectedCategory) {
        return false;
      }
      if (selectedStatus !== "ALL" && item.status !== selectedStatus) {
        return false;
      }
      if (!query) return true;
      const friendly = getFriendlyResourceName(item.affected_resource).toLowerCase();
      return (
        item.rule_id.toLowerCase().includes(query) ||
        item.title.toLowerCase().includes(query) ||
        friendly.includes(query) ||
        item.affected_resource.toLowerCase().includes(query) ||
        item.risk_classification.toLowerCase().includes(query) ||
        item.category.toLowerCase().includes(query)
      );
    });
  }, [findings, selectedSeverity, selectedCategory, selectedStatus, searchQuery]);

  const modeLabel = scanResult?.mode ? scanResult.mode.toUpperCase() : "";

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <ShieldAlert size={20} className="kpi-icon" />
            <h2 className="card-title">Security Misconfiguration Findings</h2>
            {modeLabel && (
              <span
                className={`mode-badge ${
                  modeLabel === "REAL" ? "mode-real" : "mode-mock"
                }`}
              >
                {modeLabel === "REAL" ? "LIVE GCP" : "SIMULATION"}
              </span>
            )}
          </div>
          <p className="card-subtitle">
            Evaluates your Google Cloud resources and IAM policies against security
            posture benchmarks.
          </p>
        </div>

        <button
          type="button"
          className="primary-btn"
          onClick={onRefresh}
          disabled={isLoading}
        >
          <RefreshCw size={15} className={isLoading ? "spin" : ""} />
          <span>{isLoading ? "Scanning..." : "Refresh Scan"}</span>
        </button>
      </section>

      {errorMessage && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>
              Security Scan Failed
              {errorCode ? ` (${errorCode})` : ""}
            </strong>
            <span>{errorMessage}</span>
          </div>
          <button
            type="button"
            className="alert-action"
            onClick={onRefresh}
            disabled={isLoading}
          >
            Retry
          </button>
        </div>
      )}

      {scanResult?.permission_gaps?.length > 0 && (
        <div className="alert-banner alert-warn" role="status">
          <AlertCircle size={18} />
          <div className="alert-content">
            <strong>Read-Only Permission Gaps Observed</strong>
            <span>{scanResult.permission_gaps.join(" | ")}</span>
          </div>
        </div>
      )}

      <section className="kpi-grid" aria-label="Security scan summary">
        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Target Project</span>
            <ShieldCheck size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value kpi-value-mono">
            {isLoading && !scanResult
              ? "Scanning..."
              : scanResult?.project_id || "Unavailable"}
          </div>
          <div className="kpi-meta">
            {scanResult
              ? `${scanResult.resources_scanned} resources, ${scanResult.iam_policies_scanned} IAM policy(ies)`
              : "Awaiting scan metadata"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Confirmed Findings</span>
            <ShieldAlert size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !scanResult
              ? "—"
              : scanResult
              ? scanResult.confirmed_finding_count
              : "—"}
          </div>
          <div className="kpi-meta">Verified against observed cloud configuration</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Insufficient Data</span>
            <AlertCircle size={18} className="kpi-icon kpi-icon-muted" />
          </div>
          <div className="kpi-value">
            {isLoading && !scanResult
              ? "—"
              : scanResult
              ? scanResult.insufficient_data_count
              : "—"}
          </div>
          <div className="kpi-meta">Checks missing required telemetry fields</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Scan Timestamp</span>
            <Clock size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value kpi-value-sm">
            {isLoading && !scanResult
              ? "Running..."
              : formatTimestamp(scanResult?.scan_timestamp)}
          </div>
          <div className="kpi-meta">Last read-only rule evaluation</div>
        </div>
      </section>

      {isLoading && !scanResult ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Evaluating Cloud Security Rules...</strong>
            <p className="card-subtitle">
              Checking IAM bindings, networking rules, storage hardening, and compute posture.
            </p>
          </div>
        </section>
      ) : scanResult ? (
        <>
          <section className="card">
            <div className="table-header-bar">
              <div>
                <h3 className="card-title">Severity, Category &amp; Search Filters</h3>
                <p className="card-subtitle">
                  Showing {filteredFindings.length} of {findings.length}{" "}
                  finding{findings.length === 1 ? "" : "s"}
                </p>
              </div>

              <div className="search-controls">
                <div className="search-input-wrap">
                  <Search size={16} className="search-icon" />
                  <input
                    type="search"
                    className="search-input"
                    aria-label="Search findings by rule ID, title, category, or resource"
                    placeholder="Search rule ID, resource, or category..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      className="search-clear-btn"
                      aria-label="Clear findings search"
                      onClick={() => setSearchQuery("")}
                    >
                      <X size={14} />
                    </button>
                  )}
                </div>
              </div>
            </div>

            <div className="rec-filter-rows">
              <div className="severity-strip">
                <span className="filter-group-label">Severity:</span>
                <button
                  type="button"
                  className={`type-chip ${
                    selectedSeverity === "ALL" ? "type-chip-active" : ""
                  }`}
                  onClick={() => setSelectedSeverity("ALL")}
                >
                  <span>All</span>
                  <span className="type-chip-count">{findings.length}</span>
                </button>
                {SEVERITY_ORDER.map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    className={`type-chip ${
                      selectedSeverity === sev ? "type-chip-active" : ""
                    }`}
                    onClick={() => setSelectedSeverity(sev)}
                  >
                    <span>{formatSeverityLabel(sev)}</span>
                    <span className="type-chip-count">
                      {severityCounts[sev] ?? 0}
                    </span>
                  </button>
                ))}
              </div>

              <div className="severity-strip">
                <span className="filter-group-label">Category:</span>
                {CATEGORY_OPTIONS.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    className={`type-chip ${
                      selectedCategory === cat ? "type-chip-active" : ""
                    }`}
                    onClick={() => setSelectedCategory(cat)}
                  >
                    <span>{cat === "ALL" ? "All Categories" : cat}</span>
                  </button>
                ))}

                <div className="status-filter-group">
                  {["ALL", "CONFIRMED", "INSUFFICIENT_DATA"].map((st) => (
                    <button
                      key={st}
                      type="button"
                      className={`type-chip ${
                        selectedStatus === st ? "type-chip-active" : ""
                      }`}
                      onClick={() => setSelectedStatus(st)}
                    >
                      <span>{st === "ALL" ? "All Statuses" : st}</span>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </section>

          {findings.length === 0 ? (
            <section className="card empty-state">
              <CheckCircle2 size={24} className="kpi-icon" />
              <p>
                No security misconfigurations detected for project{" "}
                <code>{scanResult.project_id}</code>.
              </p>
            </section>
          ) : filteredFindings.length === 0 ? (
            <section className="card empty-state empty-filter-state">
              <p>No findings match the current filter criteria.</p>
              <button
                type="button"
                className="refresh-btn"
                onClick={() => {
                  setSelectedSeverity("ALL");
                  setSelectedCategory("ALL");
                  setSelectedStatus("ALL");
                  setSearchQuery("");
                }}
              >
                Clear filters
              </button>
            </section>
          ) : (
            <div className="findings-list">
              {filteredFindings.map((finding, idx) => (
                <article
                  key={`${finding.rule_id}-${finding.affected_resource}-${idx}`}
                  className="card finding-card"
                >
                  <div className="finding-header">
                    <div className="finding-title-group">
                      <span className="rule-id-badge">{finding.rule_id}</span>
                      <h3 className="finding-title">{finding.title}</h3>
                    </div>

                    <div className="finding-badges">
                      <span className={severityBadgeClass(finding.severity)}>
                        {formatSeverityLabel(finding.severity)}
                      </span>
                      <span
                        className={`status-badge ${
                          finding.status === "CONFIRMED"
                            ? "status-confirmed"
                            : "status-insufficient"
                        }`}
                      >
                        {finding.status}
                      </span>
                      <span className="classification-badge">{finding.category}</span>
                      <span className="classification-badge">
                        {finding.risk_classification}
                      </span>
                    </div>
                  </div>

                  <div className="finding-resource-row">
                    <span className="finding-meta-label">Affected Resource:</span>
                    <strong>
                      {getFriendlyResourceName(finding.affected_resource)}
                    </strong>
                    <span className="asset-type-badge" title={finding.asset_type}>
                      {getShortAssetType(finding.asset_type)}
                    </span>
                    <CopyButton
                      text={finding.affected_resource}
                      label="Copy Resource ID"
                      copiedLabel="ID Copied"
                    />
                  </div>

                  <div className="finding-body-grid">
                    <div className="finding-detail-box">
                      <h4>Security Explanation</h4>
                      <p>{maskIdentitiesInText(finding.explanation, isAdminView)}</p>
                    </div>

                    <div className="finding-detail-box">
                      <h4>
                        <Wrench size={14} /> Remediation Instructions
                      </h4>
                      <p>{maskIdentitiesInText(finding.remediation, isAdminView)}</p>
                    </div>
                  </div>

                  <div className="finding-evidence-box">
                    <h4>Observed Evidence</h4>
                    <TechnicalEvidencePanel
                      title="Technical Evidence"
                      data={finding.evidence}
                      isAdminView={isAdminView}
                    />
                  </div>
                </article>
              ))}
            </div>
          )}
        </>
      ) : (
        !errorMessage && (
          <div className="card empty-state">
            Click <strong>Refresh Scan</strong> to evaluate Google Cloud security findings.
          </div>
        )
      )}
    </div>
  );
}
