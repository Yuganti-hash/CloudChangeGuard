import React, { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  HelpCircle,
  Info,
  Network,
  RefreshCw,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import AttackGraphCanvas from "../components/AttackGraphCanvas";
import TechnicalEvidencePanel from "../components/TechnicalEvidencePanel";
import {
  formatSeverityLabel,
  maskIdentitiesInText,
  severityBadgeClass,
} from "../utils/formatters";

const CLASSIFICATION_OPTIONS = ["ALL", "CONFIRMED", "POTENTIAL", "INCOMPLETE"];

function classificationBadgeClass(classification) {
  if (classification === "CONFIRMED") return "status-badge status-confirmed";
  if (classification === "POTENTIAL") return "status-badge status-potential";
  return "status-badge status-insufficient";
}

export default function AttackPathsPage({
  analysisResult,
  isLoading,
  errorMessage,
  errorCode,
  onRefresh,
  isAdminView = false,
}) {
  const [selectedClassification, setSelectedClassification] = useState("ALL");
  const [selectedPathId, setSelectedPathId] = useState(null);

  const paths = analysisResult?.attack_paths || [];
  const clsCounts = analysisResult?.classification_counts || {};

  const filteredPaths = useMemo(() => {
    if (selectedClassification === "ALL") return paths;
    return paths.filter((p) => p.classification === selectedClassification);
  }, [paths, selectedClassification]);

  useEffect(() => {
    if (filteredPaths.length === 0) {
      setSelectedPathId(null);
      return;
    }
    const stillVisible = filteredPaths.some((p) => p.path_id === selectedPathId);
    if (!stillVisible) {
      setSelectedPathId(filteredPaths[0].path_id);
    }
  }, [filteredPaths, selectedPathId]);

  const selectedPath = useMemo(
    () => filteredPaths.find((p) => p.path_id === selectedPathId) || null,
    [filteredPaths, selectedPathId]
  );

  const highestScore = useMemo(() => {
    const scores = paths
      .map((p) => p.risk_score)
      .filter((s) => typeof s === "number");
    return scores.length > 0 ? Math.max(...scores) : null;
  }, [paths]);

  const modeLabel = analysisResult?.mode ? analysisResult.mode.toUpperCase() : "";

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <Network size={20} className="kpi-icon" />
            <h2 className="card-title">Attack-Path Risk Analysis</h2>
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
            Visualizes possible attack paths and privilege escalation risks in your cloud
            environment.
          </p>
        </div>

        <button
          type="button"
          className="primary-btn"
          onClick={onRefresh}
          disabled={isLoading}
        >
          <RefreshCw size={15} className={isLoading ? "spin" : ""} />
          <span>{isLoading ? "Analyzing..." : "Refresh Attack Paths"}</span>
        </button>
      </section>

      {errorMessage && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>
              Attack-Path Analysis Failed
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

      {analysisResult?.permission_gaps?.length > 0 && (
        <div className="alert-banner alert-warn" role="status">
          <AlertCircle size={18} />
          <div className="alert-content">
            <strong>Read-Only Permission Gaps Observed</strong>
            <span>{analysisResult.permission_gaps.join(" | ")}</span>
          </div>
        </div>
      )}

      <div className="alert-banner alert-info">
        <Info size={18} />
        <div className="alert-content">
          <strong>Configuration Exposure Model (Not Evidence of Compromise)</strong>
          <span>
            Attack paths model potential privilege escalation and reachability chains
            from observed IAM, network, compute, and storage settings. A CONFIRMED or
            POTENTIAL classification highlights structural exposure — not proof of active
            intrusion.
          </span>
        </div>
      </div>

      <section className="kpi-grid" aria-label="Attack path summary">
        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Confirmed Paths</span>
            <ShieldAlert size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !analysisResult ? "—" : clsCounts.CONFIRMED ?? 0}
          </div>
          <div className="kpi-meta">Fully verified configuration chains</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Potential Paths</span>
            <GitBranch size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !analysisResult ? "—" : clsCounts.POTENTIAL ?? 0}
          </div>
          <div className="kpi-meta">Conditional on identity or credential compromise</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Incomplete Paths</span>
            <HelpCircle size={18} className="kpi-icon kpi-icon-muted" />
          </div>
          <div className="kpi-value">
            {isLoading && !analysisResult ? "—" : clsCounts.INCOMPLETE ?? 0}
          </div>
          <div className="kpi-meta">Missing firewall, ACL, or IAM telemetry</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Peak Risk Score</span>
            <Network size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !analysisResult
              ? "—"
              : highestScore !== null
              ? `${highestScore} / 100`
              : "N/A"}
          </div>
          <div className="kpi-meta">
            {analysisResult
              ? `${analysisResult.graph.node_count} nodes, ${analysisResult.graph.edge_count} edges modeled`
              : "Awaiting topology metrics"}
          </div>
        </div>
      </section>

      {isLoading && !analysisResult ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Evaluating Cloud Exposure Paths...</strong>
            <p className="card-subtitle">
              Mapping verified IAM, compute, network, and storage relationships.
            </p>
          </div>
        </section>
      ) : analysisResult ? (
        <>
          <section className="card">
            <div className="table-header-bar">
              <div>
                <h3 className="card-title">Prioritized Attack Paths</h3>
                <p className="card-subtitle">
                  Most critical paths shown first — select a path to inspect its score
                  breakdown, step evidence, and remediation
                </p>
              </div>

              <div className="severity-strip">
                {CLASSIFICATION_OPTIONS.map((cls) => (
                  <button
                    key={cls}
                    type="button"
                    className={`type-chip ${
                      selectedClassification === cls ? "type-chip-active" : ""
                    }`}
                    onClick={() => setSelectedClassification(cls)}
                  >
                    <span>{cls === "ALL" ? "All Paths" : cls}</span>
                    {cls !== "ALL" && (
                      <span className="type-chip-count">
                        {clsCounts[cls] ?? 0}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            </div>

            {paths.length === 0 ? (
              <div className="empty-state">
                <CheckCircle2 size={22} className="kpi-icon" />
                <p>
                  No confirmed, potential, or incomplete attack paths detected for{" "}
                  <code>{analysisResult.project_id}</code>.
                </p>
              </div>
            ) : filteredPaths.length === 0 ? (
              <div className="empty-state">
                No paths match the selected classification filter.
              </div>
            ) : (
              <div className="attack-path-layout">
                <div className="path-selector-list">
                  {filteredPaths.map((path) => {
                    const isSelected = selectedPath?.path_id === path.path_id;
                    return (
                      <button
                        key={path.path_id}
                        type="button"
                        className={`path-list-item ${
                          isSelected ? "path-list-item-active" : ""
                        }`}
                        onClick={() => setSelectedPathId(path.path_id)}
                      >
                        <div className="path-item-top">
                          <span className="rule-id-badge">{path.path_id}</span>
                          <span className={severityBadgeClass(path.severity)}>
                            {formatSeverityLabel(path.severity)}
                          </span>
                          <span
                            className={classificationBadgeClass(path.classification)}
                          >
                            {path.classification}
                          </span>
                        </div>
                        <div className="path-item-title">
                          {maskIdentitiesInText(path.title, isAdminView)}
                        </div>
                        <div className="path-item-meta">
                          <span>
                            Score:{" "}
                            {path.risk_score !== null
                              ? `${path.risk_score}/100`
                              : "Unscored"}
                          </span>
                          <span>Hops: {path.steps.length}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {selectedPath && (
                  <div className="path-detail-panel">
                    <div className="finding-header">
                      <div className="finding-title-group">
                        <span className="rule-id-badge">{selectedPath.path_id}</span>
                        <h3 className="finding-title">
                          {maskIdentitiesInText(selectedPath.title, isAdminView)}
                        </h3>
                      </div>
                      <div className="finding-badges">
                        <span className={severityBadgeClass(selectedPath.severity)}>
                          {formatSeverityLabel(selectedPath.severity)}
                        </span>
                        <span
                          className={classificationBadgeClass(
                            selectedPath.classification
                          )}
                        >
                          {selectedPath.classification}
                        </span>
                      </div>
                    </div>

                    {selectedPath.score_breakdown && (
                      <div>
                        <p className="kpi-meta" style={{ marginBottom: "0.5rem" }}>
                          Risk Score Calculation: Exposure (0–30) + Privilege (0–30) +
                          Reachability (0–20) + Impact (0–20)
                        </p>
                        <div className="score-breakdown-grid">
                          <div className="score-metric">
                            <span>Exposure</span>
                            <strong>{selectedPath.score_breakdown.exposure} / 30</strong>
                          </div>
                          <div className="score-metric">
                            <span>Privilege</span>
                            <strong>{selectedPath.score_breakdown.privilege} / 30</strong>
                          </div>
                          <div className="score-metric">
                            <span>Reachability</span>
                            <strong>
                              {selectedPath.score_breakdown.reachability} / 20
                            </strong>
                          </div>
                          <div className="score-metric">
                            <span>Impact</span>
                            <strong>{selectedPath.score_breakdown.impact} / 20</strong>
                          </div>
                          <div className="score-metric score-metric-total">
                            <span>Total Score</span>
                            <strong>{selectedPath.score_breakdown.total} / 100</strong>
                          </div>
                        </div>
                      </div>
                    )}

                    {selectedPath.missing_evidence?.length > 0 && (
                      <div className="alert-banner alert-warn">
                        <AlertCircle size={16} />
                        <div className="alert-content">
                          <strong>Missing Evidence</strong>
                          <span>{selectedPath.missing_evidence.join(" | ")}</span>
                        </div>
                      </div>
                    )}

                    <div className="finding-body-grid">
                      <div className="finding-detail-box">
                        <h4>Risk Explanation</h4>
                        <p>{maskIdentitiesInText(selectedPath.explanation, isAdminView)}</p>
                      </div>
                      <div className="finding-detail-box">
                        <h4>
                          <Wrench size={14} /> Recommended Remediation
                        </h4>
                        <p>{maskIdentitiesInText(selectedPath.remediation, isAdminView)}</p>
                      </div>
                    </div>

                    {selectedPath.steps.length > 0 && (
                      <div className="finding-evidence-box">
                        <h4>Attack Path Chain ({selectedPath.steps.length} Step(s))</h4>
                        <div className="hop-list">
                          {selectedPath.steps.map((step) => (
                            <div key={step.step_number} className="hop-item">
                              <div className="hop-header">
                                <span className="hop-num">Step {step.step_number}</span>
                                <span className="asset-type-badge">{step.relation}</span>
                                <span
                                  className={`status-badge ${
                                    step.verified
                                      ? "status-confirmed"
                                      : "status-insufficient"
                                  }`}
                                >
                                  {step.verified ? "VERIFIED" : "UNVERIFIED"}
                                </span>
                              </div>
                              <p className="hop-desc">
                                {maskIdentitiesInText(step.description, isAdminView)}
                              </p>
                              <TechnicalEvidencePanel
                                title="Technical Evidence"
                                data={step.evidence}
                                isAdminView={isAdminView}
                              />
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Directed Attack Graph</h3>
                <p className="card-subtitle">
                  {selectedPath
                    ? `Highlighting ${selectedPath.path_id}: ${maskIdentitiesInText(
                        selectedPath.title,
                        isAdminView
                      )}`
                    : "Visualizing identity-to-role-to-resource relationships"}
                </p>
              </div>
              <span className="endpoint-chip">
                Project: {analysisResult.project_id}
              </span>
            </div>

            <AttackGraphCanvas
              graph={analysisResult.graph}
              selectedPath={selectedPath}
              isAdminView={isAdminView}
            />
          </section>
        </>
      ) : (
        !errorMessage && (
          <div className="card empty-state">
            Click <strong>Refresh Attack Paths</strong> to evaluate potential privilege
            and exposure paths in your cloud project.
          </div>
        )
      )}
    </div>
  );
}
