import React from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Cloud,
  CloudOff,
  Cpu,
  Layers,
  Server,
  Shield,
} from "lucide-react";
import ModuleReadinessChart from "../components/ModuleReadinessChart";

export default function OverviewPage({
  connectionState,
  healthData,
  systemInfo,
  errorMessage,
  isLoading,
  onRetry,
  inventory,
  inventoryLoading,
  inventoryError,
  onNavigateToResources,
}) {
  const modules = systemInfo?.available_modules || [];
  const activeCount = modules.filter((m) => m.status === "active").length;
  const gcpConnected = Boolean(inventory && !inventoryError);

  return (
    <div className="page-stack">
      {connectionState === "disconnected" && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>Backend API Unreachable</strong>
            <span>
              {errorMessage ||
                "Unable to reach the FastAPI health endpoint. Verify the backend server is running."}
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
                ? `GCP Inventory Active (${inventory.mode.toUpperCase()}) — ${inventory.project_id}`
                : inventoryLoading
                ? "Checking GCP Inventory Connection..."
                : "GCP Inventory Unavailable"}
            </strong>
            <span>
              {gcpConnected
                ? `${inventory.total_resource_count} normalized resource(s) discovered across ${inventory.resource_types.length} asset type(s). Terraform plan diff and attack-path scoring remain upcoming phases.`
                : inventoryError ||
                  "Waiting for /api/v1/inventory response."}
            </span>
          </div>
          {onNavigateToResources && (
            <button
              type="button"
              className="alert-action-info"
              onClick={onNavigateToResources}
            >
              <span>Cloud Resources</span>
              <ArrowRight size={14} />
            </button>
          )}
        </div>
      )}

      <section className="kpi-grid" aria-label="Foundation status cards">
        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Backend Health</span>
            <Server size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading
              ? "Checking..."
              : connectionState === "connected"
              ? "Connected"
              : "Disconnected"}
          </div>
          <div className="kpi-meta">
            {healthData
              ? `Service: ${healthData.service} (${healthData.status})`
              : "GET /health endpoint check"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Project Initialization</span>
            <Shield size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {systemInfo?.project_phase ? "Phase 1 Ready" : "Initialized"}
          </div>
          <div className="kpi-meta">
            {systemInfo?.project_phase ||
              "Foundation scaffold active (awaiting backend metadata)"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">GCP Environment</span>
            {gcpConnected ? (
              <Cloud size={18} className="kpi-icon" />
            ) : (
              <CloudOff size={18} className="kpi-icon kpi-icon-muted" />
            )}
          </div>
          <div className="kpi-value">
            {inventoryLoading && !inventory
              ? "Checking..."
              : gcpConnected
              ? `${inventory.mode.toUpperCase()} (${inventory.total_resource_count})`
              : "Error"}
          </div>
          <div className="kpi-meta">
            {gcpConnected
              ? `Project: ${inventory.project_id}`
              : inventoryError || "Failed to load /api/v1/inventory"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Modules Active</span>
            <Layers size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {modules.length > 0 ? `${activeCount} / ${modules.length}` : "1 / 6"}
          </div>
          <div className="kpi-meta">
            Remaining modules are under planned development
          </div>
        </div>
      </section>

      <section className="content-grid">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">System &amp; Stack Metadata</h2>
              <p className="card-subtitle">
                Live configuration reported by <code>GET /api/v1/system/info</code>
              </p>
            </div>
            <Cpu size={18} className="card-header-icon" />
          </div>

          {isLoading ? (
            <div className="skeleton-block">Loading system metadata...</div>
          ) : systemInfo ? (
            <dl className="meta-list">
              <div className="meta-row">
                <dt>Project Name</dt>
                <dd>{systemInfo.project_name}</dd>
              </div>
              <div className="meta-row">
                <dt>Project Phase</dt>
                <dd>{systemInfo.project_phase}</dd>
              </div>
              <div className="meta-row">
                <dt>Backend Technology</dt>
                <dd>{systemInfo.backend_technology}</dd>
              </div>
              <div className="meta-row">
                <dt>Health Service</dt>
                <dd>{healthData?.service || "CloudChangeGuard API"}</dd>
              </div>
            </dl>
          ) : (
            <div className="empty-state">
              Connect to the FastAPI backend to load live system metadata.
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Platform Module Readiness</h2>
              <p className="card-subtitle">
                Phase 1 active foundation vs. planned security engine modules
              </p>
            </div>
          </div>

          {modules.length > 0 ? (
            <ModuleReadinessChart modules={modules} />
          ) : (
            <div className="empty-state">
              Module readiness chart will render once backend metadata is loaded.
            </div>
          )}
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Modules Under Development</h2>
            <p className="card-subtitle">
              Roadmap of CloudChangeGuard capabilities across implementation phases
            </p>
          </div>
        </div>

        {modules.length > 0 ? (
          <div className="module-grid">
            {modules.map((mod) => {
              const isActive = mod.status === "active";
              return (
                <div key={mod.name} className="module-item">
                  <div className="module-top">
                    <span className="module-phase">{mod.phase}</span>
                    <span
                      className={`module-badge ${
                        isActive ? "badge-active" : "badge-planned"
                      }`}
                    >
                      {isActive ? (
                        <>
                          <CheckCircle2 size={12} /> Active
                        </>
                      ) : (
                        <>
                          <Clock size={12} /> Under Development
                        </>
                      )}
                    </span>
                  </div>
                  <h3 className="module-name">{mod.name}</h3>
                  <p className="module-desc">{mod.description}</p>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="empty-state">
            Unable to display module roadmap while backend is disconnected.
          </div>
        )}
      </section>
    </div>
  );
}
