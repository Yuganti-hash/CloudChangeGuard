import React from "react";
import {
  Activity,
  Cloud,
  GitCompare,
  Info,
  LayoutDashboard,
  Lightbulb,
  Network,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";

export const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "cloud-resources", label: "Cloud Resources", icon: Cloud },
  { id: "change-analysis", label: "Change Analysis", icon: GitCompare },
  { id: "attack-paths", label: "Attack Paths", icon: Network },
  { id: "security-findings", label: "Security Findings", icon: ShieldAlert },
  { id: "recommendations", label: "Recommendations", icon: Lightbulb },
  { id: "settings", label: "Settings", icon: Settings },
];

export const ADMIN_NAV_ITEMS = [
  { id: "about-status", label: "About & Platform Status", icon: Info },
  { id: "admin-diagnostics", label: "Admin Diagnostics", icon: Terminal },
];

export default function Sidebar({
  activeSection,
  onSelectSection,
  mobileOpen,
  onCloseMobile,
  inventory,
  liveEvents,
}) {
  const pubsubRunning = Boolean(liveEvents?.consumer?.running);

  return (
    <>
      {mobileOpen && (
        <div
          className="sidebar-backdrop"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside className={`sidebar ${mobileOpen ? "sidebar-open" : ""}`}>
        <div className="sidebar-brand">
          <div className="brand-mark">
            <ShieldCheck size={22} />
          </div>
          <div className="brand-text">
            <span className="brand-title">CloudChangeGuard</span>
            <span className="brand-subtitle">Predictive Cloud Security</span>
          </div>
          <button
            type="button"
            className="mobile-close-btn"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
          >
            <X size={18} />
          </button>
        </div>

        <nav className="sidebar-nav" aria-label="Main navigation">
          <div className="nav-section-label">Security Workspace</div>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${isActive ? "nav-item-active" : ""}`}
                onClick={() => {
                  onSelectSection(item.id);
                  onCloseMobile();
                }}
              >
                <Icon size={18} />
                <span>{item.label}</span>
              </button>
            );
          })}

          <div className="nav-section-label" style={{ marginTop: "1rem" }}>
            Governance &amp; Diagnostics
          </div>
          {ADMIN_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${isActive ? "nav-item-active" : ""}`}
                onClick={() => {
                  onSelectSection(item.id);
                  onCloseMobile();
                }}
              >
                <Icon size={18} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="phase-badge">
            <Activity size={14} />
            <span>
              {pubsubRunning
                ? "Live Monitoring Active"
                : inventory
                ? "GCP Read-Only Connected"
                : "Cloud Posture Monitor"}
            </span>
          </div>
          <p className="sidebar-note">
            {inventory
              ? `Project: ${inventory.project_id} (${
                  inventory.mode === "real" ? "Live GCP" : "Simulation"
                })`
              : "Google Cloud Security Workspace"}
          </p>
        </div>
      </aside>
    </>
  );
}
