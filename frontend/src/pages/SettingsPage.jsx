import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Info,
  Lock,
  PlugZap,
  RefreshCw,
  RotateCcw,
  Save,
  Settings as SettingsIcon,
  ShieldCheck,
  Sliders,
} from "lucide-react";
import { formatTimestamp } from "../utils/formatters";

const SECTION_TABS = [
  { id: "all", label: "All Categories" },
  { id: "cloud", label: "1. Cloud Provider" },
  { id: "policies", label: "2. Security Policies" },
  { id: "risk", label: "3. Risk Analysis" },
  { id: "scans", label: "4. Scan Configuration" },
  { id: "integrations", label: "5. Integrations" },
];

function connectionBadgeClass(status) {
  if (status === "connected") return "status-badge status-confirmed";
  if (status === "permission_error") return "sev-badge sev-high";
  if (status === "disconnected" || status === "error")
    return "sev-badge sev-critical";
  if (status === "mock_mode") return "status-badge status-potential";
  return "status-badge status-insufficient";
}

function validatePoliciesForm(form) {
  const delta = Number(form.policy_block_on_risk_delta);
  const blockScore = Number(form.policy_block_on_confirmed_path_score);
  const warnScore = Number(form.policy_warn_min_path_score);

  if (!Number.isInteger(delta) || delta < 1 || delta > 200) {
    return "Risk Delta block threshold must be an integer between 1 and 200.";
  }
  if (!Number.isInteger(blockScore) || blockScore < 1 || blockScore > 100) {
    return "Confirmed Attack-Path block score must be an integer between 1 and 100.";
  }
  if (!Number.isInteger(warnScore) || warnScore < 0 || warnScore > 100) {
    return "Minimum Attack-Path warn score must be an integer between 0 and 100.";
  }
  if (warnScore > blockScore) {
    return "Minimum Attack-Path warn score cannot exceed the Confirmed Attack-Path block score.";
  }
  return "";
}

export default function SettingsPage({
  settingsData,
  isLoading,
  errorMessage,
  errorCode,
  onRefreshSettings,
  onSavePolicies,
  onResetPolicies,
  onTestConnection,
  onRunScanOperation,
  isAdminView = false,
}) {
  const [activeTab, setActiveTab] = useState("all");
  const [policyForm, setPolicyForm] = useState(null);
  const [validationError, setValidationError] = useState("");
  const [saveFeedback, setSaveFeedback] = useState("");
  const [saveError, setSaveError] = useState("");
  const [isSaving, setIsSaving] = useState(false);
  const [confirmingReset, setConfirmingReset] = useState(false);

  const [isTestingConn, setIsTestingConn] = useState(false);
  const [connTestResult, setConnTestResult] = useState(null);
  const [connTestError, setConnTestError] = useState("");
  const [runningScanId, setRunningScanId] = useState(null);

  useEffect(() => {
    if (settingsData?.security_policies) {
      setPolicyForm({ ...settingsData.security_policies });
    }
  }, [settingsData]);

  const showSection = (id) => activeTab === "all" || activeTab === id;

  const handleToggle = (key) => {
    setValidationError("");
    setSaveFeedback("");
    setSaveError("");
    setPolicyForm((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleNumericChange = (key, rawValue) => {
    setValidationError("");
    setSaveFeedback("");
    setSaveError("");
    setPolicyForm((prev) => ({ ...prev, [key]: rawValue }));
  };

  const handleSaveSubmit = async (event) => {
    event.preventDefault();
    if (!policyForm) return;
    setValidationError("");
    setSaveFeedback("");
    setSaveError("");

    const err = validatePoliciesForm(policyForm);
    if (err) {
      setValidationError(err);
      return;
    }

    setIsSaving(true);
    try {
      const payload = {
        policy_block_on_new_critical_finding: Boolean(
          policyForm.policy_block_on_new_critical_finding
        ),
        policy_block_on_risk_delta: Number(policyForm.policy_block_on_risk_delta),
        policy_block_on_confirmed_path_score: Number(
          policyForm.policy_block_on_confirmed_path_score
        ),
        policy_warn_on_noncritical_finding: Boolean(
          policyForm.policy_warn_on_noncritical_finding
        ),
        policy_warn_on_incomplete_data: Boolean(
          policyForm.policy_warn_on_incomplete_data
        ),
        policy_warn_min_path_score: Number(policyForm.policy_warn_min_path_score),
      };
      const result = await onSavePolicies(payload);
      setSaveFeedback(
        result?.message || "Security policy thresholds saved successfully."
      );
    } catch (error) {
      setSaveError(
        error?.message || "Failed to save security policy thresholds."
      );
    } finally {
      setIsSaving(false);
    }
  };

  const handleConfirmReset = async () => {
    setValidationError("");
    setSaveFeedback("");
    setSaveError("");
    setIsSaving(true);
    try {
      const result = await onResetPolicies();
      setSaveFeedback(
        result?.message || "Security policy thresholds restored to defaults."
      );
      setConfirmingReset(false);
    } catch (error) {
      setSaveError(
        error?.message || "Failed to reset security policy thresholds."
      );
    } finally {
      setIsSaving(false);
    }
  };

  const handleTestConnection = async () => {
    setIsTestingConn(true);
    setConnTestError("");
    try {
      const result = await onTestConnection();
      setConnTestResult(result);
    } catch (error) {
      setConnTestError(
        error?.message || "Connection check failed to verify cloud access."
      );
    } finally {
      setIsTestingConn(false);
    }
  };

  const handleManualScanRefresh = async (operationId) => {
    setRunningScanId(operationId);
    try {
      await onRunScanOperation(operationId);
      await onRefreshSettings();
    } finally {
      setRunningScanId(null);
    }
  };

  const cloud = settingsData?.cloud_provider;
  const defaults = settingsData?.default_security_policies;
  const riskInfo = settingsData?.risk_analysis;
  const scanOps = settingsData?.scan_operations || [];
  const integrations = settingsData?.integrations || [];

  const effectiveConnStatus =
    connTestResult?.connection_status || cloud?.connection_status || "untested";
  const effectiveConnDetail =
    connTestResult?.message || cloud?.status_detail || "";

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <SettingsIcon size={20} className="kpi-icon" />
            <h2 className="card-title">Settings &amp; Security Policy Configuration</h2>
            {settingsData?.is_modified_from_defaults && (
              <span className="mode-badge mode-mock">CUSTOM POLICIES ACTIVE</span>
            )}
          </div>
          <p className="card-subtitle">
            Manage cloud connectivity, pre-deployment policy gates, risk scoring rules,
            scanning operations, and platform integrations. Sensitive credentials are never
            stored or exposed in the browser.
          </p>
        </div>

        <button
          type="button"
          className="refresh-btn"
          onClick={onRefreshSettings}
          disabled={isLoading}
        >
          <RefreshCw size={15} className={isLoading ? "spin" : ""} />
          <span>{isLoading ? "Loading..." : "Refresh Settings"}</span>
        </button>
      </section>

      {errorMessage && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>
              Failed to Load Settings{errorCode ? ` (${errorCode})` : ""}
            </strong>
            <span>{errorMessage}</span>
          </div>
          <button
            type="button"
            className="alert-action"
            onClick={onRefreshSettings}
            disabled={isLoading}
          >
            Retry
          </button>
        </div>
      )}

      {isLoading && !settingsData ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Loading Security Configuration...</strong>
            <p className="card-subtitle">
              Retrieving active policy thresholds and integration status.
            </p>
          </div>
        </section>
      ) : settingsData ? (
        <>
          <div className="severity-strip" role="tablist" aria-label="Settings categories">
            {SECTION_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={activeTab === tab.id}
                className={`type-chip ${
                  activeTab === tab.id ? "type-chip-active" : ""
                }`}
                onClick={() => setActiveTab(tab.id)}
              >
                <span>{tab.label}</span>
              </button>
            ))}
          </div>

          {/* 1. Cloud Provider Configuration */}
          {showSection("cloud") && cloud && (
            <section className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">1. Cloud Provider Configuration</h3>
                  <p className="card-subtitle">
                    Read-only cloud workspace scope and live connectivity verification (no
                    credentials exposed)
                  </p>
                </div>
                <button
                  type="button"
                  className="primary-btn"
                  onClick={handleTestConnection}
                  disabled={isTestingConn}
                >
                  <PlugZap size={15} className={isTestingConn ? "spin" : ""} />
                  <span>{isTestingConn ? "Testing..." : "Test Connection"}</span>
                </button>
              </div>

              {connTestError && (
                <div className="alert-banner alert-error" role="alert">
                  <AlertTriangle size={16} />
                  <span>{connTestError}</span>
                </div>
              )}

              {connTestResult && (
                <div
                  className={`alert-banner ${
                    connTestResult.connection_status === "connected" ||
                    connTestResult.connection_status === "mock_mode"
                      ? "alert-info"
                      : "alert-error"
                  }`}
                  role="status"
                >
                  <Info size={16} />
                  <div className="alert-content">
                    <strong>
                      Connection Check:{" "}
                      {connTestResult.connection_status.toUpperCase()}
                    </strong>
                    <span>{connTestResult.message}</span>
                  </div>
                </div>
              )}

              <dl className="meta-list settings-meta-grid">
                <div className="meta-row">
                  <dt>Cloud Provider</dt>
                  <dd>{cloud.cloud_provider}</dd>
                </div>
                <div className="meta-row">
                  <dt>GCP Project ID</dt>
                  <dd>
                    <code>{cloud.gcp_project_id || "Not configured"}</code>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Connection Status</dt>
                  <dd>
                    <span className={connectionBadgeClass(effectiveConnStatus)}>
                      {effectiveConnStatus}
                    </span>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Authentication Method</dt>
                  <dd>{cloud.authentication_method}</dd>
                </div>
                <div className="meta-row">
                  <dt>Inventory Access Mode</dt>
                  <dd>
                    <code>{cloud.inventory_mode}</code>
                  </dd>
                </div>
                <div className="meta-row">
                  <dt>Last Successful Inventory Scan</dt>
                  <dd>{formatTimestamp(cloud.last_successful_inventory_scan, "Not run in current session")}</dd>
                </div>
                <div className="meta-row" style={{ gridColumn: "1 / -1" }}>
                  <dt>Status Detail</dt>
                  <dd>{effectiveConnDetail}</dd>
                </div>
              </dl>
            </section>
          )}

          {/* 2. Security Policy Configuration */}
          {showSection("policies") && policyForm && (
            <section className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">2. Security Policy Configuration</h3>
                  <p className="card-subtitle">
                    Configure deployment gate thresholds enforced during Infrastructure-as-Code change analysis
                  </p>
                </div>
                <Sliders size={18} className="card-header-icon" />
              </div>

              <div className="alert-banner alert-info">
                <Info size={16} />
                <div className="alert-content">
                  <strong>Policy Persistence ({settingsData.persistence_mode})</strong>
                  <span>{settingsData.persistence_note}</span>
                </div>
              </div>

              {validationError && (
                <div className="alert-banner alert-error" role="alert">
                  <AlertTriangle size={16} />
                  <span>{validationError}</span>
                </div>
              )}

              {saveError && (
                <div className="alert-banner alert-error" role="alert">
                  <AlertTriangle size={16} />
                  <span>{saveError}</span>
                </div>
              )}

              {saveFeedback && (
                <div className="alert-banner decision-allow" role="status">
                  <CheckCircle2 size={16} />
                  <span>{saveFeedback}</span>
                </div>
              )}

              <form className="policy-form" noValidate onSubmit={handleSaveSubmit}>
                <div className="policy-grid">
                  <label className="policy-field policy-toggle-card">
                    <div>
                      <strong>Block on New CRITICAL Finding</strong>
                      <span className="kpi-meta">
                        Automatically return BLOCK when any new critical misconfiguration is introduced • Default:{" "}
                        {String(defaults?.policy_block_on_new_critical_finding)}
                      </span>
                    </div>
                    <input
                      type="checkbox"
                      aria-label="Block on New CRITICAL Finding"
                      checked={Boolean(
                        policyForm.policy_block_on_new_critical_finding
                      )}
                      onChange={() =>
                        handleToggle("policy_block_on_new_critical_finding")
                      }
                    />
                  </label>

                  <label className="policy-field policy-toggle-card">
                    <div>
                      <strong>Warn on Non-Critical Findings (High / Medium)</strong>
                      <span className="kpi-meta">
                        Flag WARN on new high or medium findings • Default:{" "}
                        {String(defaults?.policy_warn_on_noncritical_finding)}
                      </span>
                    </div>
                    <input
                      type="checkbox"
                      aria-label="Warn on Non-Critical Findings"
                      checked={Boolean(
                        policyForm.policy_warn_on_noncritical_finding
                      )}
                      onChange={() =>
                        handleToggle("policy_warn_on_noncritical_finding")
                      }
                    />
                  </label>

                  <label className="policy-field policy-toggle-card">
                    <div>
                      <strong>Warn on Incomplete / Unknown Plan Data</strong>
                      <span className="kpi-meta">
                        Surface WARN when Terraform fields are unresolved before apply • Default:{" "}
                        {String(defaults?.policy_warn_on_incomplete_data)}
                      </span>
                    </div>
                    <input
                      type="checkbox"
                      aria-label="Warn on Incomplete Data"
                      checked={Boolean(policyForm.policy_warn_on_incomplete_data)}
                      onChange={() =>
                        handleToggle("policy_warn_on_incomplete_data")
                      }
                    />
                  </label>

                  <label className="policy-field policy-input-card">
                    <div>
                      <strong>Risk Delta Block Threshold (1–200)</strong>
                      <span className="kpi-meta">
                        Block deployments when total risk increases by at least this value • Default:{" "}
                        {defaults?.policy_block_on_risk_delta}
                      </span>
                    </div>
                    <input
                      type="number"
                      className="policy-number-input"
                      aria-label="Risk Delta Block Threshold"
                      min={1}
                      max={200}
                      value={policyForm.policy_block_on_risk_delta}
                      onChange={(e) =>
                        handleNumericChange(
                          "policy_block_on_risk_delta",
                          e.target.value
                        )
                      }
                    />
                  </label>

                  <label className="policy-field policy-input-card">
                    <div>
                      <strong>Confirmed Attack-Path Block Score (1–100)</strong>
                      <span className="kpi-meta">
                        Block when a newly created confirmed attack path reaches this score • Default:{" "}
                        {defaults?.policy_block_on_confirmed_path_score}
                      </span>
                    </div>
                    <input
                      type="number"
                      className="policy-number-input"
                      aria-label="Confirmed Attack-Path Block Score"
                      min={1}
                      max={100}
                      value={policyForm.policy_block_on_confirmed_path_score}
                      onChange={(e) =>
                        handleNumericChange(
                          "policy_block_on_confirmed_path_score",
                          e.target.value
                        )
                      }
                    />
                  </label>

                  <label className="policy-field policy-input-card">
                    <div>
                      <strong>Attack-Path Warn Minimum Score (0–100)</strong>
                      <span className="kpi-meta">
                        Warn when a new or worsened attack path meets or exceeds this score • Default:{" "}
                        {defaults?.policy_warn_min_path_score}
                      </span>
                    </div>
                    <input
                      type="number"
                      className="policy-number-input"
                      aria-label="Attack-Path Warn Minimum Score"
                      min={0}
                      max={100}
                      value={policyForm.policy_warn_min_path_score}
                      onChange={(e) =>
                        handleNumericChange(
                          "policy_warn_min_path_score",
                          e.target.value
                        )
                      }
                    />
                  </label>
                </div>

                <div className="policy-actions-bar">
                  <button
                    type="submit"
                    className="primary-btn"
                    disabled={isSaving}
                  >
                    <Save size={15} />
                    <span>{isSaving ? "Saving..." : "Save Changes"}</span>
                  </button>

                  {!confirmingReset ? (
                    <button
                      type="button"
                      className="refresh-btn"
                      onClick={() => setConfirmingReset(true)}
                      disabled={isSaving}
                    >
                      <RotateCcw size={15} />
                      <span>Reset to Defaults</span>
                    </button>
                  ) : (
                    <div className="reset-confirm-box" role="alertdialog" aria-label="Confirm policy reset">
                      <span>Restore all policy thresholds to configured defaults?</span>
                      <button
                        type="button"
                        className="alert-action"
                        onClick={handleConfirmReset}
                        disabled={isSaving}
                      >
                        Confirm Reset
                      </button>
                      <button
                        type="button"
                        className="refresh-btn"
                        onClick={() => setConfirmingReset(false)}
                        disabled={isSaving}
                      >
                        Cancel
                      </button>
                    </div>
                  )}
                </div>
              </form>
            </section>
          )}

          {/* 3. Risk Analysis Configuration */}
          {showSection("risk") && riskInfo && (
            <section className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">3. Risk Analysis Configuration</h3>
                  <p className="card-subtitle">
                    Standard scoring weights, severity taxonomy, and uncertainty rules
                  </p>
                </div>
                <span className="classification-badge">
                  <Lock size={12} /> Standardized Rules
                </span>
              </div>

              <div className="finding-body-grid">
                <div className="finding-detail-box">
                  <h4>Risk Index Formula &amp; Finding Weights</h4>
                  <p>{riskInfo.risk_index_formula}</p>
                  <div className="weight-chips">
                    {Object.entries(riskInfo.finding_severity_weights || {}).map(
                      ([sev, wt]) => (
                        <span key={sev} className="classification-badge">
                          {sev}: +{wt}
                        </span>
                      )
                    )}
                  </div>
                </div>

                <div className="finding-detail-box">
                  <h4>Attack-Path Score Components (0–100)</h4>
                  <ul className="verification-list">
                    {Object.entries(riskInfo.attack_path_score_components || {}).map(
                      ([comp, desc]) => (
                        <li key={comp}>
                          <strong>{comp}:</strong> {desc}
                        </li>
                      )
                    )}
                  </ul>
                </div>

                <div className="finding-detail-box">
                  <h4>Severity Definitions</h4>
                  <ul className="verification-list">
                    {Object.entries(riskInfo.severity_definitions || {}).map(
                      ([sev, desc]) => (
                        <li key={sev}>
                          <strong>{sev}:</strong> {desc}
                        </li>
                      )
                    )}
                  </ul>
                </div>

                <div className="finding-detail-box">
                  <h4>Unknown &amp; Insufficient-Evidence Handling</h4>
                  <p>
                    <strong>Unknown Terraform Fields:</strong>{" "}
                    {riskInfo.unknown_terraform_handling}
                  </p>
                  <p style={{ marginTop: "0.5rem" }}>
                    <strong>Insufficient Evidence:</strong>{" "}
                    {riskInfo.insufficient_evidence_handling}
                  </p>
                </div>
              </div>
            </section>
          )}

          {/* 4. Scan Configuration */}
          {showSection("scans") && (
            <section className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">4. Scan Configuration</h3>
                  <p className="card-subtitle">
                    On-demand posture evaluation schedules and recent execution telemetry
                  </p>
                </div>
                <Activity size={18} className="card-header-icon" />
              </div>

              <div className="table-scroll">
                <table className="resource-table">
                  <thead>
                    <tr>
                      <th>Operation</th>
                      {isAdminView && <th>Endpoint (Admin)</th>}
                      <th>Availability</th>
                      <th>Last Successful Execution</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanOps.map((op) => (
                      <tr key={op.operation_id}>
                        <td>
                          <strong>{op.name}</strong>
                        </td>
                        {isAdminView && (
                          <td>
                            <code>
                              {op.method} {op.endpoint}
                            </code>
                          </td>
                        )}
                        <td>
                          <span className="status-badge status-confirmed">
                            {op.availability}
                          </span>
                        </td>
                        <td>{formatTimestamp(op.last_successful_execution, "Not run in current session")}</td>
                        <td>
                          <span className="classification-badge">
                            {op.current_status}
                          </span>
                        </td>
                        <td>
                          {op.supports_manual_refresh ? (
                            <button
                              type="button"
                              className="refresh-btn"
                              disabled={runningScanId === op.operation_id}
                              onClick={() =>
                                handleManualScanRefresh(op.operation_id)
                              }
                            >
                              <RefreshCw
                                size={13}
                                className={
                                  runningScanId === op.operation_id ? "spin" : ""
                                }
                              />
                              <span>
                                {runningScanId === op.operation_id
                                  ? "Running..."
                                  : "Run Scan"}
                              </span>
                            </button>
                          ) : (
                            <span className="kpi-meta">Submit plan in Change Analysis</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* 5. Integrations */}
          {showSection("integrations") && (
            <section className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">5. Integrations</h3>
                  <p className="card-subtitle">
                    Readiness across Google Cloud, Terraform policy gates, CI/CD, and
                    real-time change streaming
                  </p>
                </div>
                <ShieldCheck size={18} className="card-header-icon" />
              </div>

              <div className="module-grid">
                {integrations.map((item) => (
                  <div key={item.integration_id} className="module-item">
                    <div className="module-top">
                      <span className="module-phase">{item.name}</span>
                      <span className={connectionBadgeClass(item.status)}>
                        {item.status}
                      </span>
                    </div>
                    <p className="module-desc">{item.detail}</p>
                    <div className="weight-chips">
                      {Object.entries(item.evidence || {})
                        .filter(([, v]) => isAdminView || !/\/api\/v1\//i.test(String(v)))
                        .map(([k, v]) => (
                          <span key={k} className="classification-badge">
                            {k}: {v}
                          </span>
                        ))}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </>
      ) : (
        !errorMessage && (
          <div className="card empty-state">
            Click <strong>Refresh Settings</strong> to load configuration data.
          </div>
        )
      )}
    </div>
  );
}
