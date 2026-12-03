import React from "react";
import {
  Activity,
  Database,
  Lock,
  RefreshCw,
  Server,
  ShieldAlert,
  Terminal,
  Unlock,
} from "lucide-react";
import { formatTimestamp } from "../utils/formatters";

const INTERNAL_ENDPOINTS = [
  { area: "Health", method: "GET", path: "/health", purpose: "API and PostgreSQL readiness check" },
  { area: "System", method: "GET", path: "/api/v1/system/info", purpose: "Runtime framework and module catalog" },
  { area: "Inventory", method: "GET", path: "/api/v1/inventory", purpose: "Cloud Asset Inventory collection" },
  { area: "Findings", method: "GET", path: "/api/v1/security/findings", purpose: "Misconfiguration rule evaluation" },
  { area: "Attack Paths", method: "GET", path: "/api/v1/security/attack-paths", purpose: "NetworkX attack graph analysis" },
  { area: "Change Analysis", method: "POST", path: "/api/v1/changes/analyze", purpose: "Terraform JSON plan policy evaluation" },
  { area: "Real-Time Events", method: "GET", path: "/api/v1/events/recent", purpose: "Pub/Sub consumer status and change stream" },
  { area: "History", method: "GET", path: "/api/v1/changes/history", purpose: "Persisted snapshot diffs and actors" },
  { area: "Recommendations", method: "GET", path: "/api/v1/recommendations", purpose: "Scan-verified remediation guidance" },
  { area: "Settings", method: "GET / PUT", path: "/api/v1/settings", purpose: "Runtime policies and connection check" },
];

export default function AdminDiagnosticsPage({
  isAdminView,
  onEnableAdminView,
  apiBaseUrl,
  healthData,
  systemInfo,
  liveEvents,
  onRefreshDiagnostics,
  isRefreshing,
}) {
  const consumer = liveEvents?.consumer;
  const processedMessages = liveEvents?.recent_processed_messages || [];

  if (!isAdminView) {
    return (
      <div className="page-stack">
        <section className="card placeholder-card">
          <div className="placeholder-badge">
            <Lock size={14} />
            <span>Administrator Diagnostics Restricted</span>
          </div>
          <h2 className="placeholder-title">Administrator Access Required</h2>
          <p className="placeholder-summary">
            Internal service URLs, framework versions, Pub/Sub subscription metadata, API
            routes, and unmasked identity logs are separated from ordinary operator views to
            keep the main security console clean and privacy-conscious.
          </p>
          <div className="placeholder-notice">
            <ShieldAlert size={18} />
            <span>
              Enable <strong>Admin View</strong> if you are an authorized administrator
              performing troubleshooting, API verification, or identity audit attribution.
            </span>
          </div>
          <div>
            <button
              type="button"
              className="primary-btn"
              onClick={onEnableAdminView}
            >
              <Unlock size={15} />
              <span>Switch to Administrator View</span>
            </button>
          </div>
        </section>
      </div>
    );
  }

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <Terminal size={20} className="kpi-icon" />
            <h2 className="card-title">Administrator Diagnostics &amp; Service Telemetry</h2>
            <span className="mode-badge mode-real">ADMIN VIEW ACTIVE</span>
          </div>
          <p className="card-subtitle">
            Internal backend endpoints, runtime versions, Pub/Sub consumer metrics, and raw
            identity attribution logs
          </p>
        </div>

        <button
          type="button"
          className="refresh-btn"
          onClick={onRefreshDiagnostics}
          disabled={isRefreshing}
        >
          <RefreshCw size={15} className={isRefreshing ? "spin" : ""} />
          <span>Refresh Telemetry</span>
        </button>
      </section>

      <section className="content-grid">
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Backend Runtime &amp; Database</h3>
              <p className="card-subtitle">Service endpoint and stack inspection</p>
            </div>
            <Server size={18} className="card-header-icon" />
          </div>
          <dl className="meta-list">
            <div className="meta-row">
              <dt>Backend API Base URL</dt>
              <dd><code>{apiBaseUrl}</code></dd>
            </div>
            <div className="meta-row">
              <dt>Health Service</dt>
              <dd>{healthData?.service || "CloudChangeGuard API"}</dd>
            </div>
            <div className="meta-row">
              <dt>Backend Framework Stack</dt>
              <dd>{systemInfo?.backend_technology || "Python / FastAPI"}</dd>
            </div>
            <div className="meta-row">
              <dt>Database Connectivity</dt>
              <dd>{healthData?.database?.status || "unknown"}</dd>
            </div>
            <div className="meta-row">
              <dt>Database Target (Redacted)</dt>
              <dd>{healthData?.database?.detail || "—"}</dd>
            </div>
          </dl>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Pub/Sub Consumer Telemetry</h3>
              <p className="card-subtitle">Live pull worker metrics and ADC status</p>
            </div>
            <Activity size={18} className="card-header-icon" />
          </div>
          {consumer ? (
            <dl className="meta-list">
              <div className="meta-row">
                <dt>Subscription</dt>
                <dd><code>{consumer.subscription}</code></dd>
              </div>
              <div className="meta-row">
                <dt>Authentication Mode</dt>
                <dd>{consumer.auth_mode || "ADC"}</dd>
              </div>
              <div className="meta-row">
                <dt>Worker State</dt>
                <dd>{consumer.running ? "RUNNING" : consumer.enabled ? "IDLE" : "DISABLED"}</dd>
              </div>
              <div className="meta-row">
                <dt>Last Poll / Last Event</dt>
                <dd>
                  {formatTimestamp(consumer.last_poll_at)} ·{" "}
                  {formatTimestamp(consumer.last_event_at, "None")}
                </dd>
              </div>
              <div className="meta-row">
                <dt>Counters</dt>
                <dd>
                  Processed: {consumer.messages_processed} · Skipped:{" "}
                  {consumer.duplicates_skipped} · Retries: {consumer.retry_count} ·
                  Mal: {consumer.malformed_count}
                </dd>
              </div>
            </dl>
          ) : (
            <div className="empty-state">Click Refresh Telemetry to load Pub/Sub metrics.</div>
          )}
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Internal API Endpoint Catalog</h3>
            <p className="card-subtitle">
              Backend route mappings hidden from ordinary operator views
            </p>
          </div>
          <Database size={18} className="card-header-icon" />
        </div>
        <div className="table-scroll">
          <table className="resource-table">
            <thead>
              <tr>
                <th>Module</th>
                <th>Method</th>
                <th>Route</th>
                <th>Purpose</th>
              </tr>
            </thead>
            <tbody>
              {INTERNAL_ENDPOINTS.map((ep) => (
                <tr key={ep.path}>
                  <td>{ep.area}</td>
                  <td><span className="asset-type-badge">{ep.method}</span></td>
                  <td><code>{ep.path}</code></td>
                  <td>{ep.purpose}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {processedMessages.length > 0 && (
        <section className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Recent Processed Pub/Sub Messages</h3>
              <p className="card-subtitle">Raw message ledger from PostgreSQL</p>
            </div>
          </div>
          <div className="table-scroll">
            <table className="resource-table">
              <thead>
                <tr>
                  <th>Processed At</th>
                  <th>Message ID</th>
                  <th>Source</th>
                  <th>Status</th>
                  <th>Resource</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {processedMessages.map((msg) => (
                  <tr key={msg.id}>
                    <td>{formatTimestamp(msg.processed_at)}</td>
                    <td><code>{msg.pubsub_message_id}</code></td>
                    <td><span className="asset-type-badge">{msg.event_source}</span></td>
                    <td>{msg.processing_status}</td>
                    <td><code>{msg.resource_name || "—"}</code></td>
                    <td>{msg.detail || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
