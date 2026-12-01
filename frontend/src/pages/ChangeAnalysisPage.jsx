import React, { useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  EyeOff,
  FileJson,
  GitCompare,
  HelpCircle,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Upload,
} from "lucide-react";
import AttackGraphCanvas from "../components/AttackGraphCanvas";

const DECISION_STYLES = {
  ALLOW: {
    className: "decision-banner decision-allow",
    icon: ShieldCheck,
    label: "ALLOW",
  },
  WARN: {
    className: "decision-banner decision-warn",
    icon: AlertTriangle,
    label: "WARN",
  },
  BLOCK: {
    className: "decision-banner decision-block",
    icon: ShieldOff,
    label: "BLOCK",
  },
};

function actionBadgeClass(action) {
  switch (action) {
    case "ADDED":
      return "action-badge action-added";
    case "MODIFIED":
      return "action-badge action-modified";
    case "REPLACED":
      return "action-badge action-replaced";
    case "DELETED":
      return "action-badge action-deleted";
    default:
      return "action-badge action-noop";
  }
}

export default function ChangeAnalysisPage({
  analysisResult,
  isLoading,
  errorMessage,
  errorCode,
  onAnalyzePlan,
  onRefreshLatest,
}) {
  const [planText, setPlanText] = useState("");
  const [fileName, setFileName] = useState("");
  const [baselineMode, setBaselineMode] = useState("gcp");
  const [parseError, setParseError] = useState("");

  const handleFileChange = (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setFileName(file.name);
    setParseError("");

    const reader = new FileReader();
    reader.onload = () => {
      setPlanText(String(reader.result || ""));
    };
    reader.onerror = () => {
      setParseError("Failed to read the selected JSON file.");
    };
    reader.readAsText(file);
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setParseError("");

    if (!planText.trim()) {
      setParseError("Upload a Terraform plan JSON file or paste JSON before running analysis.");
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(planText);
    } catch (err) {
      setParseError(`Invalid JSON syntax: ${err.message}`);
      return;
    }

    await onAnalyzePlan(parsed, baselineMode);
  };

  const decision = analysisResult?.policy_decision;
  const decisionMeta = decision
    ? DECISION_STYLES[decision.decision] || DECISION_STYLES.WARN
    : null;
  const DecisionIcon = decisionMeta?.icon || ShieldCheck;

  const rc = analysisResult?.risk_comparison;
  const findingDiff = analysisResult?.finding_diff;
  const pathDiff = analysisResult?.attack_path_diff;

  return (
    <div className="page-stack">
      <section className="card">
        <div className="inventory-toolbar">
          <div className="inventory-toolbar-info">
            <div className="toolbar-title-row">
              <GitCompare size={20} className="kpi-icon" />
              <h2 className="card-title">Predictive Infrastructure Change Analysis</h2>
            </div>
            <p className="card-subtitle">
              Evaluate <code>terraform show -json</code> plans before deployment via{" "}
              <code>POST /api/v1/changes/analyze</code> (read-only, no{" "}
              <code>terraform apply</code>)
            </p>
          </div>

          <button
            type="button"
            className="refresh-btn"
            onClick={onRefreshLatest}
            disabled={isLoading}
          >
            <RefreshCw size={15} className={isLoading ? "spin" : ""} />
            <span>Load Latest</span>
          </button>
        </div>

        <form className="plan-form" onSubmit={handleSubmit}>
          <div className="plan-controls-row">
            <label className="file-upload-btn">
              <Upload size={15} />
              <span>{fileName ? `Loaded: ${fileName}` : "Upload plan.json"}</span>
              <input
                type="file"
                accept=".json,application/json"
                onChange={handleFileChange}
                hidden
              />
            </label>

            <div className="baseline-select-wrap">
              <label htmlFor="baseline-mode-select">Baseline Source:</label>
              <select
                id="baseline-mode-select"
                className="baseline-select"
                value={baselineMode}
                onChange={(e) => setBaselineMode(e.target.value)}
              >
                <option value="gcp">Live GCP Inventory (gcp)</option>
                <option value="plan_only">Terraform Prior State (plan_only)</option>
              </select>
            </div>

            <button
              type="submit"
              className="primary-btn"
              disabled={isLoading}
            >
              <Play size={15} />
              <span>{isLoading ? "Analyzing Plan..." : "Analyze Plan"}</span>
            </button>
          </div>

          <textarea
            className="plan-textarea"
            rows={7}
            aria-label="Terraform plan JSON input"
            placeholder='Paste JSON output from "terraform show -json tfplan" here...'
            value={planText}
            onChange={(e) => setPlanText(e.target.value)}
          />
        </form>
      </section>

      {(parseError || errorMessage) && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>
              {parseError
                ? "Invalid Terraform Plan Input"
                : `Change Analysis Failed${errorCode ? ` (${errorCode})` : ""}`}
            </strong>
            <span>{parseError || errorMessage}</span>
          </div>
        </div>
      )}

      {isLoading && !analysisResult ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Simulating Post-Change Security Posture...</strong>
            <p className="card-subtitle">
              Comparing baseline snapshot, proposed resource diffs, and NetworkX attack paths.
            </p>
          </div>
        </section>
      ) : analysisResult ? (
        <>
          {decisionMeta && (
            <section className={decisionMeta.className} role="status">
              <DecisionIcon size={24} />
              <div className="alert-content">
                <div className="decision-title-row">
                  <strong>Policy Decision: {decisionMeta.label}</strong>
                  <span className="endpoint-chip">
                    Baseline: {analysisResult.baseline_source_label}
                  </span>
                  <span className="endpoint-chip">
                    Project: {analysisResult.project_id}
                  </span>
                </div>
                <span>{decision.summary}</span>
              </div>
            </section>
          )}

          {analysisResult.warnings?.length > 0 && (
            <div className="alert-banner alert-warn" role="status">
              <AlertCircle size={18} />
              <div className="alert-content">
                <strong>Incomplete / Unknown Plan Warnings</strong>
                <span>{analysisResult.warnings.join(" | ")}</span>
              </div>
            </div>
          )}

          <section className="kpi-grid" aria-label="Before and after risk comparison">
            <div className="card kpi-card">
              <div className="kpi-header">
                <span className="kpi-label">Before Risk Index</span>
                <FileJson size={18} className="kpi-icon kpi-icon-muted" />
              </div>
              <div className="kpi-value">{rc.before_risk_index}</div>
              <div className="kpi-meta">
                Peak path:{" "}
                {rc.before_peak_path_score !== null
                  ? `${rc.before_peak_path_score}/100`
                  : "None"}
              </div>
            </div>

            <div className="card kpi-card">
              <div className="kpi-header">
                <span className="kpi-label">After Risk Index</span>
                <ShieldAlert size={18} className="kpi-icon" />
              </div>
              <div className="kpi-value">{rc.after_risk_index}</div>
              <div className="kpi-meta">
                Peak path:{" "}
                {rc.after_peak_path_score !== null
                  ? `${rc.after_peak_path_score}/100`
                  : "None"}
              </div>
            </div>

            <div className="card kpi-card">
              <div className="kpi-header">
                <span className="kpi-label">Risk Delta</span>
                <GitCompare size={18} className="kpi-icon" />
              </div>
              <div
                className={`kpi-value ${
                  rc.risk_delta > 0
                    ? "delta-positive"
                    : rc.risk_delta < 0
                    ? "delta-negative"
                    : ""
                }`}
              >
                {rc.risk_delta > 0 ? `+${rc.risk_delta}` : rc.risk_delta}
              </div>
              <div className="kpi-meta">
                {rc.drivers.length} risk driver(s) identified
              </div>
            </div>

            <div className="card kpi-card">
              <div className="kpi-header">
                <span className="kpi-label">Findings &amp; Paths Delta</span>
                <CheckCircle2 size={18} className="kpi-icon" />
              </div>
              <div className="kpi-value kpi-value-sm">
                +{findingDiff.introduced.length} / -{findingDiff.resolved.length} Findings
              </div>
              <div className="kpi-meta">
                +{pathDiff.new_paths.length} new, {pathDiff.worsened_paths.length}{" "}
                worsened, -{pathDiff.resolved_paths.length} resolved paths
              </div>
            </div>
          </section>

          {decision.triggered_policies.length > 0 && (
            <section className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Triggered Policy Rules</h3>
                  <p className="card-subtitle">
                    Configurable thresholds driving the {decision.decision} decision
                  </p>
                </div>
              </div>
              <div className="findings-list">
                {decision.triggered_policies.map((tp) => (
                  <div key={tp.policy_id} className="module-item">
                    <div className="module-top">
                      <span className="rule-id-badge">{tp.policy_id}</span>
                      <span
                        className={`sev-badge ${
                          tp.decision === "BLOCK" ? "sev-critical" : "sev-medium"
                        }`}
                      >
                        {tp.decision}
                      </span>
                    </div>
                    <p className="module-desc">{tp.reason}</p>
                    <div className="kpi-meta">
                      Threshold: <code>{tp.threshold}</code> | Observed:{" "}
                      <code>{tp.observed_value}</code>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Terraform Resource Changes</h3>
                <p className="card-subtitle">
                  {analysisResult.resource_changes.length} planned resource
                  change(s) with sensitive-field redaction and unknown-field tracking
                </p>
              </div>
            </div>

            {analysisResult.resource_changes.length === 0 ? (
              <div className="empty-state">
                No resource changes found in this Terraform plan.
              </div>
            ) : (
              <div className="table-scroll">
                <table className="resource-table">
                  <thead>
                    <tr>
                      <th>Address</th>
                      <th>Terraform Type</th>
                      <th>Action</th>
                      <th>Safeguard Indicators</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysisResult.resource_changes.map((ch) => (
                      <tr key={ch.address}>
                        <td>
                          <code className="finding-resource-code">{ch.address}</code>
                        </td>
                        <td>
                          <span className="asset-type-badge">{ch.resource_type}</span>
                        </td>
                        <td>
                          <span className={actionBadgeClass(ch.action)}>
                            {ch.action}
                          </span>
                        </td>
                        <td>
                          <div className="finding-badges">
                            {ch.sensitive_fields.length > 0 && (
                              <span
                                className="status-badge status-potential"
                                title={ch.sensitive_fields.join(", ")}
                              >
                                <EyeOff size={12} /> {ch.sensitive_fields.length} Sensitive
                                Redacted
                              </span>
                            )}
                            {ch.unknown_fields.length > 0 && (
                              <span
                                className="status-badge status-insufficient"
                                title={ch.unknown_fields.join(", ")}
                              >
                                <HelpCircle size={12} /> {ch.unknown_fields.length} Unknown
                              </span>
                            )}
                            {ch.sensitive_fields.length === 0 &&
                              ch.unknown_fields.length === 0 && (
                                <span className="kpi-meta">Known / Non-sensitive</span>
                              )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="content-grid">
            <div className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Security Findings Diff</h3>
                  <p className="card-subtitle">
                    Phase 3 misconfigurations introduced vs. resolved
                  </p>
                </div>
              </div>

              <div className="diff-group">
                <h4>Introduced ({findingDiff.introduced.length})</h4>
                {findingDiff.introduced.length === 0 ? (
                  <p className="kpi-meta">No new confirmed findings introduced.</p>
                ) : (
                  findingDiff.introduced.map((f, idx) => (
                    <div key={`intro-${f.rule_id}-${idx}`} className="hop-item">
                      <div className="hop-header">
                        <span className="rule-id-badge">{f.rule_id}</span>
                        <span className="sev-badge sev-critical">{f.severity}</span>
                        <span>{f.title}</span>
                      </div>
                      <code className="finding-resource-code">{f.affected_resource}</code>
                    </div>
                  ))
                )}

                <h4>Resolved ({findingDiff.resolved.length})</h4>
                {findingDiff.resolved.length === 0 ? (
                  <p className="kpi-meta">No existing findings resolved.</p>
                ) : (
                  findingDiff.resolved.map((f, idx) => (
                    <div key={`res-${f.rule_id}-${idx}`} className="hop-item">
                      <div className="hop-header">
                        <span className="rule-id-badge">{f.rule_id}</span>
                        <span className="status-badge status-confirmed">RESOLVED</span>
                        <span>{f.title}</span>
                      </div>
                      <code className="finding-resource-code">{f.affected_resource}</code>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Predictive Attack-Path Diff</h3>
                  <p className="card-subtitle">
                    New, worsened, and resolved Phase 4 NetworkX paths
                  </p>
                </div>
              </div>

              <div className="diff-group">
                <h4>
                  New / Worsened (
                  {pathDiff.new_paths.length + pathDiff.worsened_paths.length})
                </h4>
                {pathDiff.new_paths.length + pathDiff.worsened_paths.length === 0 ? (
                  <p className="kpi-meta">No new or worsened attack paths predicted.</p>
                ) : (
                  [...pathDiff.new_paths, ...pathDiff.worsened_paths].map((p) => (
                    <div key={p.path_id} className="hop-item">
                      <div className="hop-header">
                        <span className="rule-id-badge">{p.path_id}</span>
                        <span className="status-badge status-potential">
                          {p.classification}
                        </span>
                        <span>
                          Score:{" "}
                          {p.risk_score !== null ? `${p.risk_score}/100` : "Unscored"}
                        </span>
                      </div>
                      <p className="hop-desc">{p.title}</p>
                    </div>
                  ))
                )}

                <h4>Resolved ({pathDiff.resolved_paths.length})</h4>
                {pathDiff.resolved_paths.length === 0 ? (
                  <p className="kpi-meta">No existing attack paths resolved.</p>
                ) : (
                  pathDiff.resolved_paths.map((p) => (
                    <div key={`res-${p.path_id}`} className="hop-item">
                      <div className="hop-header">
                        <span className="rule-id-badge">{p.path_id}</span>
                        <span className="status-badge status-confirmed">RESOLVED</span>
                      </div>
                      <p className="hop-desc">{p.title}</p>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>

          <section className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Predicted Post-Change Attack Graph</h3>
                <p className="card-subtitle">
                  After-change NetworkX topology ({analysisResult.after_graph.node_count}{" "}
                  nodes, {analysisResult.after_graph.edge_count} edges)
                </p>
              </div>
            </div>
            <AttackGraphCanvas
              graph={analysisResult.after_graph}
              selectedPath={
                pathDiff.new_paths[0] || pathDiff.worsened_paths[0] || null
              }
            />
          </section>
        </>
      ) : (
        !errorMessage &&
        !parseError && (
          <section className="card empty-state">
            <FileJson size={24} className="kpi-icon" />
            <p>
              Upload or paste a <code>terraform show -json</code> plan above and
              click <strong>Analyze Plan</strong> to predict security findings,
              attack paths, and policy gate decisions.
            </p>
          </section>
        )
      )}
    </div>
  );
}
