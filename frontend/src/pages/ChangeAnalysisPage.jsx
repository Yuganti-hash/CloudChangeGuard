import React, { useMemo, useState } from "react";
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
  Wrench,
} from "lucide-react";
import AttackGraphCanvas from "../components/AttackGraphCanvas";
import CopyButton from "../components/CopyButton";
import TechnicalEvidencePanel from "../components/TechnicalEvidencePanel";
import {
  formatSeverityLabel,
  formatTimestamp,
  getFriendlyResourceName,
  getShortAssetType,
  maskEmailAddress,
  maskIdentitiesInText,
  severityBadgeClass,
} from "../utils/formatters";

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
    case "CREATED":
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

function classificationBadgeClass(classification) {
  const upper = (classification || "").toUpperCase();
  if (upper === "SAFE") return "classification-badge classification-safe";
  if (upper === "RISKY") return "classification-badge classification-risky";
  return "classification-badge classification-informational";
}

export default function ChangeAnalysisPage({
  analysisResult,
  isLoading,
  errorMessage,
  errorCode,
  onAnalyzePlan,
  onRefreshLatest,
  liveEvents = null,
  liveEventsLoading = false,
  liveEventsError = "",
  onRefreshLiveEvents = null,
  isAdminView = false,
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

  const changeCounts = useMemo(() => {
    const counts = { ADDED: 0, MODIFIED: 0, REPLACED: 0, DELETED: 0 };
    for (const ch of analysisResult?.resource_changes || []) {
      if (counts[ch.action] !== undefined) {
        counts[ch.action] += 1;
      }
    }
    return counts;
  }, [analysisResult]);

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
              Evaluate Infrastructure-as-Code plans before deployment to highlight risky
              changes, predicted attack paths, and policy gate outcomes. Read-only
              analysis — no cloud resources are modified unless an explicit deployment
              integration is used.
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
              <label htmlFor="baseline-mode-select">Baseline Inventory:</label>
              <select
                id="baseline-mode-select"
                className="baseline-select"
                value={baselineMode}
                onChange={(e) => setBaselineMode(e.target.value)}
              >
                <option value="gcp">Live GCP Inventory</option>
                <option value="plan_only">Terraform Prior State</option>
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
            placeholder='Paste exported Terraform plan JSON (e.g. from "terraform show -json") here...'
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
              Comparing baseline inventory, proposed resource changes, security rules, and
              predicted attack paths.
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
                  <h3 className="card-title">Triggered Deployment Policy Rules</h3>
                  <p className="card-subtitle">
                    Policy thresholds driving the {decision.decision} outcome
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
            <div className="table-header-bar">
              <div>
                <h3 className="card-title">Proposed Resource Changes</h3>
                <p className="card-subtitle">
                  {analysisResult.resource_changes.length} planned resource change(s) with
                  sensitive-field redaction and unknown-field tracking
                </p>
              </div>
              <div className="severity-strip">
                <span className="action-badge action-added">+{changeCounts.ADDED} Added</span>
                <span className="action-badge action-modified">
                  ~{changeCounts.MODIFIED} Modified
                </span>
                <span className="action-badge action-replaced">
                  ↻{changeCounts.REPLACED} Replaced
                </span>
                <span className="action-badge action-deleted">
                  ×{changeCounts.DELETED} Deleted
                </span>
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
                      <th>Resource Address</th>
                      <th>Resource Type</th>
                      <th>Change Action</th>
                      <th>Safeguards</th>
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
                  <h3 className="card-title">Security Risk Impact &amp; Corrections</h3>
                  <p className="card-subtitle">
                    Misconfigurations introduced vs. resolved, with explanations and fixes
                  </p>
                </div>
              </div>

              <div className="diff-group">
                <h4>Introduced Risks ({findingDiff.introduced.length})</h4>
                {findingDiff.introduced.length === 0 ? (
                  <p className="kpi-meta">No new confirmed security risks introduced.</p>
                ) : (
                  findingDiff.introduced.map((f, idx) => (
                    <div key={`intro-${f.rule_id}-${idx}`} className="hop-item">
                      <div className="hop-header">
                        <span className="rule-id-badge">{f.rule_id}</span>
                        <span className={severityBadgeClass(f.severity)}>
                          {formatSeverityLabel(f.severity)}
                        </span>
                        <strong>{f.title}</strong>
                      </div>
                      <div className="finding-resource-row">
                        <span className="kpi-meta">
                          Resource: {getFriendlyResourceName(f.affected_resource)}
                        </span>
                        <CopyButton
                          text={f.affected_resource}
                          label="Copy Resource ID"
                          copiedLabel="Copied"
                        />
                      </div>
                      {f.explanation && (
                        <p className="hop-desc">
                          <strong>Why it is dangerous:</strong>{" "}
                          {maskIdentitiesInText(f.explanation, isAdminView)}
                        </p>
                      )}
                      {f.remediation && (
                        <p className="hop-desc">
                          <Wrench size={12} style={{ verticalAlign: "middle" }} />{" "}
                          <strong>Recommended correction:</strong>{" "}
                          {maskIdentitiesInText(f.remediation, isAdminView)}
                        </p>
                      )}
                      {f.evidence && Object.keys(f.evidence).length > 0 && (
                        <TechnicalEvidencePanel
                          title="Technical Evidence"
                          data={f.evidence}
                          isAdminView={isAdminView}
                        />
                      )}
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
                      <span className="kpi-meta">
                        {getFriendlyResourceName(f.affected_resource)}
                      </span>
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
                    New, worsened, and resolved exposure chains from this plan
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
                      <p className="hop-desc">
                        <strong>{maskIdentitiesInText(p.title, isAdminView)}</strong>
                      </p>
                      {p.explanation && (
                        <p className="hop-desc">
                          {maskIdentitiesInText(p.explanation, isAdminView)}
                        </p>
                      )}
                      {p.remediation && (
                        <p className="hop-desc">
                          <strong>Recommended correction:</strong>{" "}
                          {maskIdentitiesInText(p.remediation, isAdminView)}
                        </p>
                      )}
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
                      <p className="hop-desc">
                        {maskIdentitiesInText(p.title, isAdminView)}
                      </p>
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
                  Simulated exposure topology ({analysisResult.after_graph.node_count} nodes,{" "}
                  {analysisResult.after_graph.edge_count} edges)
                </p>
              </div>
            </div>
            <AttackGraphCanvas
              graph={analysisResult.after_graph}
              selectedPath={
                pathDiff.new_paths[0] || pathDiff.worsened_paths[0] || null
              }
              isAdminView={isAdminView}
            />
          </section>
        </>
      ) : (
        !errorMessage &&
        !parseError && (
          <section className="card empty-state">
            <FileJson size={24} className="kpi-icon" />
            <p>
              Upload or paste a Terraform plan JSON above and click{" "}
              <strong>Analyze Plan</strong> to predict security risks, attack paths, and
              deployment policy outcomes.
            </p>
          </section>
        )
      )}

      {(liveEvents || liveEventsLoading || liveEventsError) && (
        <section className="card" aria-label="Real-time GCP event stream">
          <div className="card-header">
            <div>
              <h3 className="card-title">Live Cloud Change Event Stream</h3>
              <p className="card-subtitle">
                Real-time resource and IAM changes detected from your Google Cloud
                environment
              </p>
              {liveEvents?.consumer && (
                <div className="weight-chips" style={{ marginTop: "0.45rem" }}>
                  <span
                    className={`state-pill ${
                      liveEvents.consumer.last_error
                        ? "state-inactive"
                        : liveEvents.consumer.running
                        ? "state-active"
                        : "state-neutral"
                    }`}
                  >
                    Event Stream:{" "}
                    {liveEvents.consumer.last_error
                      ? "ERROR"
                      : liveEvents.consumer.running
                      ? "CONNECTED (LIVE)"
                      : liveEvents.consumer.enabled
                      ? "STANDBY"
                      : "DISABLED"}
                  </span>
                  <span className="kpi-meta">
                    Processed: {liveEvents.consumer.messages_processed} · Duplicates
                    Filtered: {liveEvents.consumer.duplicates_skipped}
                    {liveEvents.consumer.last_poll_at
                      ? ` · Last Checked: ${formatTimestamp(liveEvents.consumer.last_poll_at)}`
                      : ""}
                    {isAdminView && liveEvents.consumer.subscription
                      ? ` · Subscription: ${liveEvents.consumer.subscription}`
                      : ""}
                  </span>
                </div>
              )}
            </div>
            {onRefreshLiveEvents && (
              <button
                type="button"
                className="refresh-btn"
                onClick={onRefreshLiveEvents}
                disabled={liveEventsLoading}
              >
                <RefreshCw size={14} className={liveEventsLoading ? "spin" : ""} />
                <span>Refresh Stream</span>
              </button>
            )}
          </div>

          {liveEvents?.consumer?.last_error && (
            <div className="alert-banner alert-error" role="alert" style={{ marginTop: "0.75rem" }}>
              <AlertTriangle size={18} />
              <div className="alert-content">
                <strong>Real-Time Monitoring Error</strong>
                <span>{liveEvents.consumer.last_error}</span>
              </div>
            </div>
          )}

          {liveEventsError && (
            <div className="alert-banner alert-error" role="alert" style={{ marginTop: "0.75rem" }}>
              <AlertTriangle size={18} />
              <div className="alert-content">
                <strong>Unable to Load Live Event Stream</strong>
                <span>{liveEventsError}</span>
              </div>
            </div>
          )}

          {(liveEvents?.recent_change_events || []).some(
            (ev) => (ev.classification || "").toUpperCase() === "RISKY"
          ) && (
            <div className="alert-banner alert-error" role="alert" style={{ marginTop: "0.75rem" }}>
              <ShieldAlert size={18} />
              <div className="alert-content">
                <strong>Security Warning: RISKY GCP Configuration Change Detected</strong>
                <span>
                  {maskIdentitiesInText(
                    liveEvents.recent_change_events.find(
                      (ev) => (ev.classification || "").toUpperCase() === "RISKY"
                    )?.diff_summary?.classification_reasons?.[0] ||
                      "One or more recent cloud changes triggered CloudChangeGuard security rules.",
                    isAdminView
                  )}
                </span>
              </div>
            </div>
          )}

          {(liveEvents?.recent_change_events || []).length === 0 ? (
            <p className="kpi-meta" style={{ marginTop: "0.75rem" }}>
              No live GCP change events recorded yet. Make a change in Google Cloud
              Console and click <strong>Refresh Stream</strong>.
            </p>
          ) : (
            <div className="table-scroll" style={{ marginTop: "0.75rem" }}>
              <table className="resource-table">
                <thead>
                  <tr>
                    <th>Event Time</th>
                    <th>Resource</th>
                    <th>Event Source</th>
                    <th>Change Type</th>
                    <th>Actor</th>
                    <th>Classification</th>
                    <th>Warning / Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {liveEvents.recent_change_events.map((ev) => {
                    const reason =
                      ev.diff_summary?.classification_reasons?.[0] ||
                      "Recorded live cloud configuration change.";
                    const source =
                      ev.event_source ||
                      ev.diff_summary?.event_source ||
                      "REALTIME_EVENT";
                    return (
                      <tr key={ev.id}>
                        <td>{formatTimestamp(ev.event_timestamp)}</td>
                        <td>
                          <div className="resource-name-cell">
                            <span className="resource-display-name">
                              {getFriendlyResourceName(ev.resource_name, ev.display_name)}
                            </span>
                            <div className="finding-resource-row">
                              <span className="kpi-meta">
                                {getShortAssetType(ev.asset_type)}
                              </span>
                              <CopyButton
                                text={ev.resource_name}
                                label="Copy ID"
                                copiedLabel="Copied"
                              />
                            </div>
                          </div>
                        </td>
                        <td>
                          <span className="asset-type-badge">{source}</span>
                        </td>
                        <td>
                          <span className={actionBadgeClass(ev.action)}>
                            {ev.action}
                          </span>
                        </td>
                        <td>
                          {ev.actor_email
                            ? maskEmailAddress(ev.actor_email, isAdminView)
                            : "—"}
                        </td>
                        <td>
                          <span className={classificationBadgeClass(ev.classification)}>
                            {ev.classification}
                          </span>
                        </td>
                        <td>{maskIdentitiesInText(reason, isAdminView)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
