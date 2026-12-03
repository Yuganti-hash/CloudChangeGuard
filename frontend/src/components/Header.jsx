import React from "react";
import { Lock, Menu, RefreshCw, ShieldCheck, Unlock, Wifi, WifiOff } from "lucide-react";

export default function Header({
  activeLabel,
  connectionState,
  isRefreshing,
  onRefresh,
  onOpenMobileMenu,
  isAdminView = false,
  onToggleAdminView,
}) {
  const statusConfig = {
    connected: {
      label: "CloudChangeGuard Services: Connected",
      className: "status-pill status-connected",
      icon: Wifi,
    },
    disconnected: {
      label: "CloudChangeGuard Services: Disconnected",
      className: "status-pill status-disconnected",
      icon: WifiOff,
    },
    loading: {
      label: "CloudChangeGuard Services: Checking...",
      className: "status-pill status-loading",
      icon: RefreshCw,
    },
  };

  const current = statusConfig[connectionState] || statusConfig.loading;
  const StatusIcon = current.icon;

  return (
    <header className="top-header">
      <div className="header-left">
        <button
          type="button"
          className="mobile-menu-btn"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
        >
          <Menu size={20} />
        </button>
        <div>
          <div className="header-eyebrow">CloudChangeGuard Security Console</div>
          <h1 className="header-title">{activeLabel}</h1>
        </div>
      </div>

      <div className="header-right">
        <div className={current.className} role="status" aria-live="polite">
          <StatusIcon
            size={14}
            className={connectionState === "loading" ? "spin" : ""}
          />
          <span>{current.label}</span>
        </div>

        {onToggleAdminView && (
          <button
            type="button"
            className={`role-toggle-btn ${isAdminView ? "role-toggle-admin" : ""}`}
            onClick={onToggleAdminView}
            aria-pressed={isAdminView}
            title={
              isAdminView
                ? "Administrator View active: unmasked identities and diagnostics accessible"
                : "Standard View active: personal identities masked"
            }
          >
            {isAdminView ? <Unlock size={14} /> : <Lock size={14} />}
            <span>{isAdminView ? "Admin View" : "Standard View"}</span>
          </button>
        )}

        <button
          type="button"
          className="refresh-btn"
          onClick={onRefresh}
          disabled={isRefreshing}
        >
          <RefreshCw size={15} className={isRefreshing ? "spin" : ""} />
          <span>{isRefreshing ? "Refreshing" : "Refresh"}</span>
        </button>
      </div>
    </header>
  );
}
