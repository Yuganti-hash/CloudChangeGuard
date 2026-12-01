import React, { useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardCopy,
  Code2,
  Info,
  Lightbulb,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";

const SEVERITY_OPTIONS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const CATEGORY_OPTIONS = ["ALL", "IAM", "NETWORK", "STORAGE", "COMPUTE"];
const STATUS_OPTIONS = ["ALL", "OPEN", "IN_PROGRESS", "RESOLVED"];

function severityClass(severity) {
  const map = {
    CRITICAL: "sev-critical",
    HIGH: "sev-high",
    MEDIUM: "sev-medium",
    LOW: "sev-low",
    INFO: "sev-info",
  };
  return `sev-badge ${map[severity] || "sev-info"}`;
}

function remediationStatusClass(status) {
  if (status === "RESOLVED") return "status-badge status-confirmed";
  if (status === "IN_PROGRESS") return "status-badge status-potential";
  return "status-badge status-open";
}

export default function RecommendationsPage({
  recommendationsData,
  isLoading,
  errorMessage,
  errorCode,
  onRefresh,
}) {
  const [selectedSeverity, setSelectedSeverity] = useState("ALL");
  const [selectedCategory, setSelectedCategory] = useState("ALL");
  const [selectedStatus, setSelectedStatus] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [copiedId, setCopiedId] = useState(null);

  const items = recommendationsData?.recommendations || [];
  const summary = recommendationsData?.summary || {};

  const filteredItems = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return items.filter((rec) => {
      if (selectedSeverity !== "ALL" && rec.severity !== selectedSeverity) {
        return false;
      }
      if (selectedCategory !== "ALL" && rec.category !== selectedCategory) {
        return false;
      }
      if (
        selectedStatus !== "ALL" &&
        rec.remediation_status !== selectedStatus
      ) {
        return false;
      }
      if (!query) return true;
      return (
        rec.finding_id.toLowerCase().includes(query) ||
        rec.affected_resource.toLowerCase().includes(query) ||
        rec.title.toLowerCase().includes(query) ||
        rec.resource_type.toLowerCase().includes(query)
      );
    });
  }, [items, selectedSeverity, selectedCategory, selectedStatus, searchQuery]);

  const handleCopyTerraform = async (recId, hcl) => {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(hcl);
      }
      setCopiedId(recId);
      setTimeout(() => {
        setCopiedId((prev) => (prev === recId ? null : prev));
      }, 2000);
    } catch {
      setCopiedId(null);
    }
  };

  const modeLabel = recommendationsData?.mode
    ? recommendationsData.mode.toUpperCase()
    : "";

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <Lightbulb size={20} className="kpi-icon" />
            <h2 className="card-title">Security Remediation Centre</h2>
            {modeLabel && (
              <span
                className={`mode-badge ${
                  modeLabel === "REAL" ? "mode-real" : "mode-mock"
                }`}
              >
                {modeLabel} MODE
              </span>
            )}
          </div>
          <p className="card-subtitle">
            Actionable remediation guidance derived from live findings via{" "}
            <code>GET /api/v1/recommendations</code>
          </p>
        </div>

        <button
          type="button"
          className="primary-btn"
          onClick={onRefresh}
          disabled={isLoading}
        >
          <RefreshCw size={15} className={isLoading ? "spin" : ""} />
          <span>{isLoading ? "Refreshing..." : "Refresh Recommendations"}</span>
        </button>
      </section>

      {errorMessage && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>
              Failed to Load Recommendations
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

      {recommendationsData?.permission_gaps?.length > 0 && (
        <div className="alert-banner alert-warn" role="status">
          <AlertCircle size={18} />
          <div className="alert-content">
            <strong>Read-Only Permission Gaps Observed</strong>
            <span>{recommendationsData.permission_gaps.join(" | ")}</span>
          </div>
        </div>
      )}

      <section className="rec-kpi-grid" aria-label="Recommendations summary">
        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Total Recommendations</span>
            <Lightbulb size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !recommendationsData
              ? "—"
              : summary.total_recommendations ?? 0}
          </div>
          <div className="kpi-meta">
            {recommendationsData
              ? `Project: ${recommendationsData.project_id}`
              : "Derived from live scan"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Critical</span>
            <ShieldAlert size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !recommendationsData
              ? "—"
              : summary.critical_count ?? 0}
          </div>
          <div className="kpi-meta">Immediate exposure remediation</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">High Priority</span>
            <AlertTriangle size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !recommendationsData ? "—" : summary.high_count ?? 0}
          </div>
          <div className="kpi-meta">High-impact security gaps</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Medium Priority</span>
            <Info size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !recommendationsData
              ? "—"
              : summary.medium_count ?? 0}
          </div>
          <div className="kpi-meta">Hygiene and hardening improvements</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Resolved (Verified)</span>
            <ShieldCheck size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !recommendationsData
              ? "—"
              : summary.resolved_count ?? 0}
          </div>
          <div className="kpi-meta">Confirmed absent on re-scan</div>
        </div>
      </section>

      {recommendationsData?.status_tracking_note && (
        <div className="alert-banner alert-info">
          <Info size={18} />
          <div className="alert-content">
            <strong>Scan-Verified Status Policy</strong>
            <span>{recommendationsData.status_tracking_note}</span>
          </div>
        </div>
      )}

      {isLoading && !recommendationsData ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Generating Remediation Guidance...</strong>
            <p className="card-subtitle">
              Mapping observed security findings to actionable cloud remediation steps.
            </p>
          </div>
        </section>
      ) : recommendationsData ? (
        <>
          <section className="card">
            <div className="table-header-bar">
              <div>
                <h3 className="card-title">Filter &amp; Search Recommendations</h3>
                <p className="card-subtitle">
                  Showing {filteredItems.length} of {items.length} recommendation
                  {items.length === 1 ? "" : "s"}
                </p>
              </div>

              <div className="search-controls">
                <div className="search-input-wrap">
                  <Search size={16} className="search-icon" />
                  <input
                    type="search"
                    className="search-input"
                    aria-label="Search recommendations by finding ID, resource name, or title"
                    placeholder="Search finding ID, resource, or title..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      className="search-clear-btn"
                      aria-label="Clear recommendations search"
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
                {SEVERITY_OPTIONS.map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    className={`type-chip ${
                      selectedSeverity === sev ? "type-chip-active" : ""
                    }`}
                    onClick={() => setSelectedSeverity(sev)}
                  >
                    <span>{sev}</span>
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
                    <span>{cat}</span>
                  </button>
                ))}

                <span className="filter-group-label filter-group-spacer">
                  Status:
                </span>
                {STATUS_OPTIONS.map((st) => (
                  <button
                    key={st}
                    type="button"
                    className={`type-chip ${
                      selectedStatus === st ? "type-chip-active" : ""
                    }`}
                    onClick={() => setSelectedStatus(st)}
                  >
                    <span>{st}</span>
                  </button>
                ))}
              </div>
            </div>
          </section>

          {items.length === 0 ? (
            <section className="card empty-state">
              <CheckCircle2 size={24} className="kpi-icon" />
              <p>
                No open or resolved recommendations for project{" "}
                <code>{recommendationsData.project_id}</code>.
              </p>
            </section>
          ) : filteredItems.length === 0 ? (
            <section className="card empty-state empty-filter-state">
              <p>No recommendations match the current filter criteria.</p>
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
              {filteredItems.map((rec) => {
                const isCopied = copiedId === rec.recommendation_id;
                return (
                  <article key={rec.recommendation_id} className="card finding-card">
                    <div className="finding-header">
                      <div className="finding-title-group">
                        <span className="rule-id-badge">{rec.finding_id}</span>
                        <h3 className="finding-title">{rec.title}</h3>
                      </div>

                      <div className="finding-badges">
                        <span className={severityClass(rec.severity)}>
                          {rec.severity}
                        </span>
                        <span
                          className={remediationStatusClass(
                            rec.remediation_status
                          )}
                        >
                          {rec.remediation_status}
                        </span>
                        <span className="classification-badge">
                          {rec.category}
                        </span>
                      </div>
                    </div>

                    <div className="finding-resource-row">
                      <span className="finding-meta-label">
                        Affected Resource:
                      </span>
                      <code className="finding-resource-code">
                        {rec.affected_resource}
                      </code>
                      <span className="asset-type-badge">
                        {rec.resource_type}
                      </span>
                    </div>

                    {rec.missing_information?.length > 0 && (
                      <div className="alert-banner alert-warn">
                        <AlertCircle size={16} />
                        <div className="alert-content">
                          <strong>Additional Information Required Before Fix</strong>
                          <span>{rec.missing_information.join(" | ")}</span>
                        </div>
                      </div>
                    )}

                    <div className="finding-body-grid">
                      <div className="finding-detail-box">
                        <h4>Problem Explanation</h4>
                        <p>{rec.problem_explanation}</p>
                      </div>

                      <div className="finding-detail-box">
                        <h4>Why It Matters</h4>
                        <p>{rec.why_it_matters}</p>
                      </div>

                      <div className="finding-detail-box">
                        <h4>
                          <Wrench size={14} /> Recommended Remediation
                        </h4>
                        <p>{rec.recommended_remediation}</p>
                      </div>

                      <div className="finding-detail-box">
                        <h4>
                          <ShieldCheck size={14} /> Expected Security Improvement
                        </h4>
                        <p>{rec.expected_improvement}</p>
                      </div>
                    </div>

                    {rec.verification_instructions?.length > 0 && (
                      <div className="finding-detail-box">
                        <h4>Verification Instructions</h4>
                        <ul className="verification-list">
                          {rec.verification_instructions.map((step) => (
                            <li key={step}>{step}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {rec.terraform_example && (
                      <div className="finding-evidence-box">
                        <div className="snippet-header">
                          <h4>
                            <Code2 size={14} /> Illustrative Terraform Example (
                            {rec.terraform_example.resource_type})
                          </h4>
                          <button
                            type="button"
                            className="refresh-btn"
                            onClick={() =>
                              handleCopyTerraform(
                                rec.recommendation_id,
                                rec.terraform_example.hcl
                              )
                            }
                          >
                            {isCopied ? (
                              <>
                                <Check size={14} />
                                <span>Copied</span>
                              </>
                            ) : (
                              <>
                                <ClipboardCopy size={14} />
                                <span>Copy Example</span>
                              </>
                            )}
                          </button>
                        </div>
                        <p className="snippet-review-note">
                          {rec.terraform_example.review_notice}
                        </p>
                        <pre className="evidence-pre">
                          {rec.terraform_example.hcl}
                        </pre>
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          )}
        </>
      ) : (
        !errorMessage && (
          <div className="card empty-state">
            Click Refresh Recommendations to load remediation guidance.
          </div>
        )
      )}
    </div>
  );
}
