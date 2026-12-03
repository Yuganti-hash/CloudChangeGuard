import React, { useMemo } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cloud,
  CloudOff,
  Database,
  GitCompare,
  Layers,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  formatTimestamp,
  getFriendlyResourceName,
  maskEmailAddress,
  maskIdentitiesInText,
} from "../utils/formatters";

function derivePostureSummary(securityData, attackPathsData, gcpConnected) {
  if (!gcpConnected) {
    return {
      label: "Disconnected",
      tone: "posture-unknown",
      detail: "Connect Google Cloud to evaluate live posture.",
    };
  }
  if (!securityData) {
    return {
      label: "Evaluating...",
      tone: "posture-neutral",
      detail: "Collecting security findings and exposure graph.",
    };
  }
  const counts = securityData.severity_counts || {};
  const critical = counts.CRITICAL || 0;
  const high = counts.HIGH || 0;
  const medium = counts.MEDIUM || 0;
  const confirmedPaths = attackPathsData?.classification_counts?.CONFIRMED || 0;

  if (critical > 0 || confirmedPaths > 0) {
    return {
      label: "Critical Attention",
      tone: "posture-critical",
      detail: `${critical} critical finding(s) and ${confirmedPaths} confirmed attack path(s) require immediate review.`,
    };
  }
  if (high > 0) {
    return {
      label: "Elevated Risk",
      tone: "posture-high",
      detail: `${high} high-severity finding(s) detected across your project.`,
    };
  }
  if (medium > 0) {
    return {
      label: "Moderate Risk",
      tone: "posture-medium",
      detail: `${medium} medium-severity hygiene finding(s) observed.`,
    };
  }
  if ((securityData.confirmed_finding_count || 0) === 0) {
    return {
      label: "Strong Posture",
      tone: "posture-healthy",
      detail: "No confirmed security misconfigurations detected in current scan.",
    };
  }
  return {
    label: "Monitored",
    tone: "posture-neutral",
    detail: "Security evaluation complete.",
  };
}

function classificationBadgeClass(classification) {
  const upper = String(classification || "").toUpperCase();
  if (upper === "SAFE") return "classification-badge classification-safe";
  if (upper === "RISKY") return "classification-badge classification-risky";
  return "classification-badge classification-informational";
}

export default function OverviewPage({
  connectionState,
  systemInfo,
  errorMessage,
  isLoading,
  onRetry,
  inventory,
  inventoryLoading,
  inventoryError,
  securityData,
  securityLoading,
  attackPathsData,
  attackPathsLoading,
  changeHistoryData,
  liveEventsData,
  isAdminView = false,
  onNavigate,
  onRefreshPosture,
}) {
  const modules = systemInfo?.available_modules || [];
  const activeCount = modules.filter((m) => m.status === "active").length;
  const gcpConnected = Boolean(inventory && !inventoryError);
  const posture = useMemo(
    () => derivePostureSummary(securityData, attackPathsData, gcpConnected),
    [securityData, attackPathsData, gcpConnected]
  );

  const severityCounts = securityData?.severity_counts || {};
  const pathCounts = attackPathsData?.classification_counts || {};
  const totalAttackPaths =
    (pathCounts.CONFIRMED || 0) +
    (pathCounts.POTENTIAL || 0) +
    (pathCounts.INCOMPLETE || 0);

  const recentRealtimeEvents = (liveEventsData?.recent_change_events || []).slice(0, 5);
  const latestChanges = (changeHistoryData?.items || []).slice(0, 5);
  const consumer = liveEventsData?.consumer;

  const severityRows = [
    { key: "CRITICAL", label: "Critical", count: severityCounts.CRITICAL ?? 0, barClass: "bar-critical" },
    { key: "HIGH", label: "High", count: severityCounts.HIGH ?? 0, barClass: "bar-high" },
    { key: "MEDIUM", label: "Medium", count: severityCounts.MEDIUM ?? 0, barClass: "bar-medium" },
    { key: "LOW", label: "Low", count: severityCounts.LOW ?? 0, barClass: "bar-low" },
    { key: "INFO", label: "Informational", count: severityCounts.INFO ?? 0, barClass: "bar-info" },
  ];
  const maxSeverityCount = Math.max(1, ...severityRows.map((r) => r.count));

  return (
    <div className="page-stack">
      {connectionState === "disconnected" && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>CloudChangeGuard Services Unavailable</strong>
            <span>
              {errorMessage ||
                "Unable to connect to CloudChangeGuard monitoring services. Please try again."}
            </span>
          </div>
          <button type="button" className="alert-action" onClick={onRetry}>
            Retry
          </button>
        </div>
      )}

      {connectionState === "connected" && (
        <div className="alert-banner alert-info">
          {gcpConnected ? <Cloud size={18} /> : <CloudOff size={18} />}
          <div className="alert-content">
            <strong>
              {gcpConnected
                ? `Google Cloud Connected — ${inventory.project_id}`
                : inventoryLoading
                ? "Connecting to Google Cloud Environment..."
                : "Google Cloud Connection Issue"}
            </strong>
            <span>
              {gcpConnected
                ? `${inventory.total_resource_count} resource(s) monitored across ${
                    inventory.resource_types.length
                  } asset type(s). ${
                    consumer?.running
                      ? "Real-time change monitoring is active."
                      : "Read-only asset posture evaluation active."
                  }`
                : inventoryError || "Unable to retrieve Google Cloud resource inventory."}
            </span>
          </div>
          <div className="banner-actions">
            {onRefreshPosture && (
              <button
                type="button"
                className="alert-action-info"
                onClick={onRefreshPosture}
                disabled={securityLoading || attackPathsLoading || inventoryLoading}
              >
                <RefreshCw
                  size={14}
                  className={
                    securityLoading || attackPathsLoading || inventoryLoading ? "spin" : ""
                  }
                />
                <span>Evaluate Posture</span>
              </button>
            )}
            {onNavigate && (
              <button
                type="button"
                className="alert-action-info"
                onClick={() => onNavigate("cloud-resources")}
              >
                <span>Cloud Resources</span>
                <ArrowRight size={14} />
              </button>
            )}
          </div>
        </div>
      )}

      <section className="kpi-grid" aria-label="Security posture overview">
        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Overall Security Posture</span>
            <ShieldCheck size={18} className="kpi-icon" />
          </div>
          <div className={`kpi-value ${posture.tone}`}>{posture.label}</div>
          <div className="kpi-meta">{posture.detail}</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Total Cloud Resources</span>
            <Database size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {inventoryLoading && !inventory
              ? "—"
              : inventory
              ? inventory.total_resource_count
              : "0"}
          </div>
          <div className="kpi-meta">
            {gcpConnected
              ? `Cloud Status: Connected (${inventory.resource_types.length} types)`
              : "Cloud Status: Unavailable"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Active Security Findings</span>
            <ShieldAlert size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {securityLoading && !securityData
              ? "—"
              : securityData
              ? securityData.confirmed_finding_count
              : "—"}
          </div>
          <div className="kpi-meta">
            {securityData
              ? `${severityCounts.CRITICAL ?? 0} Critical · ${
                  severityCounts.HIGH ?? 0
                } High · ${severityCounts.MEDIUM ?? 0} Medium · ${
                  severityCounts.LOW ?? 0
                } Low`
              : "Evaluating security rules..."}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Potential Attack Paths</span>
            <Network size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {attackPathsLoading && !attackPathsData
              ? "—"
              : attackPathsData
              ? totalAttackPaths
              : "—"}
          </div>
          <div className="kpi-meta">
            {attackPathsData
              ? `${pathCounts.CONFIRMED ?? 0} Confirmed · ${
                  pathCounts.POTENTIAL ?? 0
                } Potential · ${pathCounts.INCOMPLETE ?? 0} Incomplete`
              : "Evaluating graph linkages..."}
          </div>
        </div>
      </section>

      <section className="content-grid">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Risk Summary &amp; Findings Breakdown</h2>
              <p className="card-subtitle">
                Active security findings grouped by severity level
              </p>
            </div>
            {onNavigate && (
              <button
                type="button"
                className="refresh-btn"
                onClick={() => onNavigate("security-findings")}
              >
                <span>View Findings</span>
                <ArrowRight size={14} />
              </button>
            )}
          </div>

          {!securityData && securityLoading ? (
            <div className="skeleton-block">Evaluating security findings...</div>
          ) : securityData ? (
            <div className="severity-bars">
              {severityRows.map((row) => (
                <div key={row.key} className="severity-bar-row">
                  <span className="severity-bar-label">{row.label}</span>
                  <div className="severity-bar-track">
                    <div
                      className={`severity-bar-fill ${row.barClass}`}
                      style={{
                        width:
                          row.count === 0
                            ? "0%"
                            : `${Math.max(8, Math.round((row.count / maxSeverityCount) * 100))}%`,
                      }}
                    />
                  </div>
                  <span className="severity-bar-count">{row.count}</span>
                </div>
              ))}
              <p className="kpi-meta" style={{ marginTop: "0.5rem" }}>
                Last posture scan: {formatTimestamp(securityData.scan_timestamp)} ·{" "}
                {securityData.resources_scanned} resources and{" "}
                {securityData.iam_policies_scanned} IAM policy(ies) evaluated.
              </p>
            </div>
          ) : (
            <div className="empty-state">
              Click <strong>Evaluate Posture</strong> above to summarize active findings.
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Security Capabilities &amp; Monitoring Readiness</h2>
              <p className="card-subtitle">
                Operational status across core CloudChangeGuard protection modules
              </p>
            </div>
            {onNavigate && (
              <button
                type="button"
                className="refresh-btn"
                onClick={() => onNavigate("about-status")}
              >
                <span>Platform Status</span>
                <ArrowRight size={14} />
              </button>
            )}
          </div>

          <dl className="meta-list">
            <div className="meta-row">
              <dt>Cloud Asset Discovery</dt>
              <dd>
                <span className={`state-pill ${gcpConnected ? "state-active" : "state-inactive"}`}>
                  {gcpConnected ? "Operational" : "Disconnected"}
                </span>
              </dd>
            </div>
            <div className="meta-row">
              <dt>Real-Time Change Monitoring</dt>
              <dd>
                <span
                  className={`state-pill ${
                    consumer?.last_error
                      ? "state-inactive"
                      : consumer?.running
                      ? "state-active"
                      : "state-neutral"
                  }`}
                >
                  {consumer?.last_error
                    ? "Attention Required"
                    : consumer?.running
                    ? "Live & Listening"
                    : consumer?.enabled
                    ? "Standby"
                    : "Manual Scan Mode"}
                </span>
              </dd>
            </div>
            <div className="meta-row">
              <dt>Predictive IaC Policy Gate</dt>
              <dd>
                <span className="state-pill state-active">Ready</span>
              </dd>
            </div>
            <div className="meta-row">
              <dt>Active Platform Capabilities</dt>
              <dd>
                {modules.length > 0 ? `${activeCount} / ${modules.length} Active` : "Operational"}
              </dd>
            </div>
          </dl>
        </div>
      </section>

      <section className="content-grid">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Recent Real-Time Security Events</h2>
              <p className="card-subtitle">
                Latest live configuration changes received from Google Cloud
              </p>
            </div>
            {onNavigate && (
              <button
                type="button"
                className="refresh-btn"
                onClick={() => onNavigate("change-analysis")}
              >
                <Activity size={14} />
                <span>Live Stream</span>
              </button>
            )}
          </div>

          {recentRealtimeEvents.length === 0 ? (
            <div className="empty-state">
              No real-time cloud change events captured yet.
            </div>
          ) : (
            <div className="compact-event-list">
              {recentRealtimeEvents.map((ev) => (
                <div key={ev.id} className="compact-event-item">
                  <div className="compact-event-top">
                    <strong>
                      {getFriendlyResourceName(ev.resource_name, ev.display_name)}
                    </strong>
                    <span className={classificationBadgeClass(ev.classification)}>
                      {ev.classification}
                    </span>
                  </div>
                  <div className="compact-event-meta">
                    <span>{ev.action}</span>
                    <span>•</span>
                    <span>
                      Actor:{" "}
                      {ev.actor_email
                        ? maskEmailAddress(ev.actor_email, isAdminView)
                        : "System / Unattributed"}
                    </span>
                    <span>•</span>
                    <span>{formatTimestamp(ev.event_timestamp)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Latest Detected Configuration Changes</h2>
              <p className="card-subtitle">
                Most recent baseline &amp; snapshot differences recorded in history
              </p>
            </div>
            {onNavigate && (
              <button
                type="button"
                className="refresh-btn"
                onClick={() => onNavigate("cloud-resources")}
              >
                <GitCompare size={14} />
                <span>Change History</span>
              </button>
            )}
          </div>

          {latestChanges.length === 0 ? (
            <div className="empty-state">
              No configuration changes recorded in recent scan history yet.
            </div>
          ) : (
            <div className="compact-event-list">
              {latestChanges.map((ev) => {
                const reason =
                  ev.diff_summary?.classification_reasons?.[0] ||
                  "Recorded resource state change.";
                return (
                  <div key={ev.id} className="compact-event-item">
                    <div className="compact-event-top">
                      <strong>
                        {getFriendlyResourceName(ev.resource_name, ev.display_name)}
                      </strong>
                      <span className={classificationBadgeClass(ev.classification)}>
                        {ev.classification}
                      </span>
                    </div>
                    <p className="compact-event-reason">
                      {maskIdentitiesInText(reason, isAdminView)}
                    </p>
                    <div className="compact-event-meta">
                      <span>{ev.action}</span>
                      <span>•</span>
                      <span>{formatTimestamp(ev.event_timestamp)}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {!isLoading && connectionState === "connected" && activeCount === modules.length && modules.length > 0 && (
        <div className="alert-banner decision-allow">
          <CheckCircle2 size={18} />
          <div className="alert-content">
            <strong>All Core Security Modules Active</strong>
            <span>
              Inventory discovery, posture scanning, attack-path modeling, predictive change
              analysis, remediation guidance, and live event monitoring are operational.
            </span>
          </div>
          {onNavigate && (
            <button
              type="button"
              className="alert-action-info"
              onClick={() => onNavigate("recommendations")}
            >
              <Layers size={14} />
              <span>View Recommendations</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}
