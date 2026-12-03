import React, { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardCopy,
  Code2,
  Eye,
  Info,
  Lightbulb,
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
  getFriendlyResourceName,
  getShortAssetType,
  maskIdentitiesInText,
  severityBadgeClass,
} from "../utils/formatters";

const SEVERITY_OPTIONS = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const CATEGORY_OPTIONS = ["ALL", "IAM", "NETWORK", "STORAGE", "COMPUTE"];
const STATUS_OPTIONS = ["ALL", "OPEN", "IN_PROGRESS", "RESOLVED"];
const REVIEW_STORAGE_KEY = "ccg_recommendations_under_review";

function remediationStatusClass(status) {
  if (status === "RESOLVED") return "status-badge status-confirmed";
  if (status === "IN_PROGRESS") return "status-badge status-potential";
  return "status-badge status-open";
}

function remediationStatusLabel(status) {
  if (status === "RESOLVED") return "RESOLVED (Verified)";
  if (status === "IN_PROGRESS") return "UNDER REVIEW";
  return "OPEN";
}

export default function RecommendationsPage({
  recommendationsData,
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
  const [copiedId, setCopiedId] = useState(null);
  const [underReviewMap, setUnderReviewMap] = useState(() => {
    try {
      const saved = window?.localStorage?.getItem(REVIEW_STORAGE_KEY);
      return saved ? JSON.parse(saved) : {};
    } catch {
      return {};
    }
  });

  useEffect(() => {
    try {
      window?.localStorage?.setItem(
        REVIEW_STORAGE_KEY,
        JSON.stringify(underReviewMap)
      );
    } catch {
      // Ignore storage errors in constrained environments
    }
  }, [underReviewMap]);

  const rawItems = recommendationsData?.recommendations || [];
  const summary = recommendationsData?.summary || {};

  const itemsWithEffectiveStatus = useMemo(
    () =>
      rawItems.map((rec) => {
        if (
          rec.remediation_status !== "RESOLVED" &&
          underReviewMap[rec.recommendation_id]
        ) {
          return { ...rec, remediation_status: "IN_PROGRESS" };
        }
        return rec;
      }),
    [rawItems, underReviewMap]
  );

  const filteredItems = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return itemsWithEffectiveStatus.filter((rec) => {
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
      const friendly = getFriendlyResourceName(rec.affected_resource).toLowerCase();
      return (
        rec.finding_id.toLowerCase().includes(query) ||
        friendly.includes(query) ||
        rec.affected_resource.toLowerCase().includes(query) ||
        rec.title.toLowerCase().includes(query) ||
        rec.resource_type.toLowerCase().includes(query)
      );
    });
  }, [
    itemsWithEffectiveStatus,
    selectedSeverity,
    selectedCategory,
    selectedStatus,
    searchQuery,
  ]);

  const handleToggleUnderReview = (recId) => {
    setUnderReviewMap((prev) => {
      const next = { ...prev };
      if (next[recId]) {
        delete next[recId];
      } else {
        next[recId] = true;
      }
      return next;
    });
  };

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
                {modeLabel === "REAL" ? "LIVE GCP" : "SIMULATION"}
              </span>
            )}
          </div>
          <p className="card-subtitle">
            Prioritized remediation steps derived from active findings. No automatic
            remediation is executed — verify fixes by running a fresh scan.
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
            <strong>Manual Remediation &amp; Scan-Verified Status Policy</strong>
            <span>
              {recommendationsData.status_tracking_note} You may mark items{" "}
              <strong>Under Review</strong> while preparing fixes; resolution is confirmed
              when a new scan verifies the finding is resolved.
            </span>
          </div>
        </div>
      )}

      {isLoading && !recommendationsData ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Generating Remediation Guidance...</strong>
            <p className="card-subtitle">
              Mapping active security findings to prioritized cloud remediation steps.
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
                  Showing {filteredItems.length} of {rawItems.length} recommendation
                  {rawItems.length === 1 ? "" : "s"}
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
                    <span>{sev === "ALL" ? "ALL" : formatSeverityLabel(sev)}</span>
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
                    <span>{st === "ALL" ? "ALL" : remediationStatusLabel(st)}</span>
                  </button>
                ))}
              </div>
            </div>
          </section>

          {rawItems.length === 0 ? (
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
                const isUnderReview = rec.remediation_status === "IN_PROGRESS";
                const isResolved = rec.remediation_status === "RESOLVED";
                return (
                  <article key={rec.recommendation_id} className="card finding-card">
                    <div className="finding-header">
                      <div className="finding-title-group">
                        <span className="rule-id-badge">{rec.finding_id}</span>
                        <h3 className="finding-title">{rec.title}</h3>
                      </div>

                      <div className="finding-badges">
                        <span className={severityBadgeClass(rec.severity)}>
                          {formatSeverityLabel(rec.severity)}
                        </span>
                        <span
                          className={remediationStatusClass(
                            rec.remediation_status
                          )}
                        >
                          {remediationStatusLabel(rec.remediation_status)}
                        </span>
                        <span className="classification-badge">
                          {rec.category}
                        </span>
                      </div>
                    </div>

                    <div className="finding-resource-row">
                      <span className="finding-meta-label">Affected Resource:</span>
                      <strong>{getFriendlyResourceName(rec.affected_resource)}</strong>
                      <span className="asset-type-badge" title={rec.resource_type}>
                        {getShortAssetType(rec.resource_type)}
                      </span>
                      <CopyButton
                        text={rec.affected_resource}
                        label="Copy Resource ID"
                        copiedLabel="ID Copied"
                      />
                    </div>

                    {!isResolved && (
                      <div className="action-btn-group">
                        <button
                          type="button"
                          className="refresh-btn"
                          onClick={() => handleToggleUnderReview(rec.recommendation_id)}
                        >
                          <Eye size={13} />
                          <span>
                            {isUnderReview ? "Mark Open" : "Mark Under Review"}
                          </span>
                        </button>
                        <button
                          type="button"
                          className="refresh-btn"
                          onClick={onRefresh}
                          disabled={isLoading}
                        >
                          <RefreshCw size={13} className={isLoading ? "spin" : ""} />
                          <span>Verify Resolution via Re-Scan</span>
                        </button>
                      </div>
                    )}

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
                        <h4>Associated Finding &amp; Problem</h4>
                        <p>{maskIdentitiesInText(rec.problem_explanation, isAdminView)}</p>
                      </div>

                      <div className="finding-detail-box">
                        <h4>Why It Matters</h4>
                        <p>{maskIdentitiesInText(rec.why_it_matters, isAdminView)}</p>
                      </div>

                      <div className="finding-detail-box">
                        <h4>
                          <Wrench size={14} /> Remediation Steps
                        </h4>
                        <p>{maskIdentitiesInText(rec.recommended_remediation, isAdminView)}</p>
                      </div>

                      <div className="finding-detail-box">
                        <h4>
                          <ShieldCheck size={14} /> Risk Reduction Summary
                        </h4>
                        <p>{maskIdentitiesInText(rec.expected_improvement, isAdminView)}</p>
                      </div>
                    </div>

                    {rec.verification_instructions?.length > 0 && (
                      <div className="finding-detail-box">
                        <h4>Verification Instructions</h4>
                        <ul className="verification-list">
                          {rec.verification_instructions.map((step) => (
                            <li key={step}>{maskIdentitiesInText(step, isAdminView)}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {rec.evidence && Object.keys(rec.evidence).length > 0 && (
                      <div className="finding-evidence-box">
                        <h4>Supporting Evidence</h4>
                        <TechnicalEvidencePanel
                          title="Technical Evidence"
                          data={rec.evidence}
                          isAdminView={isAdminView}
                        />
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
            Click <strong>Refresh Recommendations</strong> to load remediation guidance.
          </div>
        )
      )}
    </div>
  );
}
