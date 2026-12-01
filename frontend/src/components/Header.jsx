import React from "react";
import { Menu, RefreshCw, ServerCrash, Wifi, WifiOff } from "lucide-react";

export default function Header({
  activeLabel,
  connectionState,
  isRefreshing,
  onRefresh,
  onOpenMobileMenu,
  apiBaseUrl,
}) {
  const statusConfig = {
    connected: {
      label: "Connected",
      className: "status-pill status-connected",
      icon: Wifi,
    },
    disconnected: {
      label: "Disconnected",
      className: "status-pill status-disconnected",
      icon: WifiOff,
    },
    loading: {
      label: "Checking...",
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
          <div className="header-eyebrow">CloudChangeGuard Console</div>
          <h1 className="header-title">{activeLabel}</h1>
        </div>
      </div>

      <div className="header-right">
        <div className="endpoint-chip" title={`Health target: ${apiBaseUrl}/health`}>
          <ServerCrash size={14} className="endpoint-icon" />
          <span>{apiBaseUrl}</span>
        </div>

        <div className={current.className} role="status" aria-live="polite">
          <StatusIcon
            size={14}
            className={connectionState === "loading" ? "spin" : ""}
          />
          <span>Backend: {current.label}</span>
        </div>

        <button
          type="button"
          className="refresh-btn"
          onClick={onRefresh}
          disabled={isRefreshing}
        >
          <RefreshCw size={15} className={isRefreshing ? "spin" : ""} />
          <span>{isRefreshing ? "Checking" : "Refresh"}</span>
        </button>
      </div>
    </header>
  );
}
