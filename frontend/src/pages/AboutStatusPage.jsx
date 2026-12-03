import React from "react";
import { CheckCircle2, Clock, Layers, Shield } from "lucide-react";
import ModuleReadinessChart from "../components/ModuleReadinessChart";

export default function AboutStatusPage({ systemInfo, healthData, isLoading }) {
  const modules = systemInfo?.available_modules || [];
  const activeCount = modules.filter((m) => m.status === "active").length;

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <Shield size={20} className="kpi-icon" />
            <h2 className="card-title">About CloudChangeGuard &amp; Project Status</h2>
          </div>
          <p className="card-subtitle">
            Platform architecture overview, module capability matrix, and implementation progress
          </p>
        </div>
      </section>

      <section className="content-grid">
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Platform Summary</h3>
              <p className="card-subtitle">
                Predictive cloud security posture and change impact platform for Google Cloud
              </p>
            </div>
            <Layers size={18} className="card-header-icon" />
          </div>

          {isLoading ? (
            <div className="skeleton-block">Loading platform summary...</div>
          ) : (
            <dl className="meta-list">
              <div className="meta-row">
                <dt>Platform Name</dt>
                <dd>{systemInfo?.project_name || "CloudChangeGuard"}</dd>
              </div>
              <div className="meta-row">
                <dt>Current Milestone</dt>
                <dd>{systemInfo?.project_phase || "Operational Monitoring"}</dd>
              </div>
              <div className="meta-row">
                <dt>Service Status</dt>
                <dd>{healthData?.status === "healthy" ? "Operational" : "Unavailable"}</dd>
              </div>
              <div className="meta-row">
                <dt>Active Platform Modules</dt>
                <dd>{modules.length > 0 ? `${activeCount} / ${modules.length} Active` : "Active"}</dd>
              </div>
            </dl>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Capability Readiness</h3>
              <p className="card-subtitle">
                Operational capabilities vs. planned enhancements
              </p>
            </div>
          </div>
          {modules.length > 0 ? (
            <ModuleReadinessChart modules={modules} />
          ) : (
            <div className="empty-state">
              Capability chart renders once platform status data is available.
            </div>
          )}
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Implementation Phases &amp; Roadmap</h3>
            <p className="card-subtitle">
              Detailed capability breakdown separated from day-to-day security operations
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
                          <Clock size={12} /> Planned
                        </>
                      )}
                    </span>
                  </div>
                  <h4 className="module-name">{mod.name}</h4>
                  <p className="module-desc">{mod.description}</p>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="empty-state">
            Platform status details are unavailable while services are disconnected.
          </div>
        )}
      </section>
    </div>
  );
}
