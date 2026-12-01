import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  Clock,
  Cloud,
  Database,
  FolderKanban,
  Layers,
  MapPin,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) return isoString;
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function getStateBadgeClass(state) {
  if (!state) return "state-pill state-unknown";
  const upper = state.toUpperCase();
  if (["ENABLED", "ACTIVE", "RUNNING", "READY"].includes(upper)) {
    return "state-pill state-active";
  }
  if (["DISABLED", "TERMINATED", "STOPPED", "SUSPENDED"].includes(upper)) {
    return "state-pill state-inactive";
  }
  return "state-pill state-neutral";
}

function getShortAssetType(assetType) {
  if (!assetType) return "Unknown";
  const parts = assetType.split("/");
  return parts.length > 1 ? parts[parts.length - 1] : assetType;
}

export default function CloudResourcesPage({
  inventory,
  isLoading,
  errorMessage,
  errorCode,
  onRefresh,
}) {
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedType, setSelectedType] = useState("ALL");

  const resources = inventory?.resources || [];
  const resourceTypes = inventory?.resource_types || [];

  const typeCounts = useMemo(() => {
    const counts = new Map();
    for (const res of resources) {
      const key = res.asset_type || "unknown";
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([assetType, count]) => ({
        assetType,
        shortType: getShortAssetType(assetType),
        count,
      }))
      .sort((a, b) => b.count - a.count || a.assetType.localeCompare(b.assetType));
  }, [resources]);

  const filteredResources = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return resources.filter((res) => {
      if (selectedType !== "ALL" && res.asset_type !== selectedType) {
        return false;
      }
      if (!query) return true;
      const displayName = (res.display_name || "").toLowerCase();
      const fullName = (res.name || "").toLowerCase();
      const assetType = (res.asset_type || "").toLowerCase();
      const state = (res.state || "").toLowerCase();
      return (
        displayName.includes(query) ||
        fullName.includes(query) ||
        assetType.includes(query) ||
        state.includes(query)
      );
    });
  }, [resources, searchQuery, selectedType]);

  const modeLabel = inventory?.mode ? inventory.mode.toUpperCase() : "UNKNOWN";
  const isRealMode = modeLabel === "REAL";

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <Cloud size={20} className="kpi-icon" />
            <h2 className="card-title">GCP Cloud Asset Inventory</h2>
            {inventory?.mode && (
              <span
                className={`mode-badge ${
                  isRealMode ? "mode-real" : "mode-mock"
                }`}
              >
                {modeLabel} MODE
              </span>
            )}
          </div>
          <p className="card-subtitle">
            Live read-only asset discovery from{" "}
            <code>GET /api/v1/inventory</code>
          </p>
        </div>

        <button
          type="button"
          className="primary-btn"
          onClick={onRefresh}
          disabled={isLoading}
        >
          <RefreshCw size={15} className={isLoading ? "spin" : ""} />
          <span>{isLoading ? "Refreshing..." : "Refresh Inventory"}</span>
        </button>
      </section>

      {errorMessage && (
        <div className="alert-banner alert-error" role="alert">
          <AlertTriangle size={18} />
          <div className="alert-content">
            <strong>
              Failed to Load GCP Inventory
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

      <section className="kpi-grid" aria-label="GCP inventory summary">
        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">GCP Project ID</span>
            <FolderKanban size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value kpi-value-mono">
            {isLoading && !inventory
              ? "Loading..."
              : inventory?.project_id || "Unavailable"}
          </div>
          <div className="kpi-meta">Configured target project scope</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Inventory Mode</span>
            <ShieldCheck size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !inventory ? "Checking..." : inventory?.mode ? modeLabel : "Unavailable"}
          </div>
          <div className="kpi-meta">
            {isRealMode
              ? "Authenticated via Windows ADC"
              : inventory?.mode === "mock"
              ? "Simulated sample inventory"
              : "Awaiting backend response"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Total Resource Count</span>
            <Database size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !inventory
              ? "—"
              : inventory
              ? inventory.total_resource_count
              : "—"}
          </div>
          <div className="kpi-meta">
            {resourceTypes.length > 0
              ? `Across ${resourceTypes.length} resource type${
                  resourceTypes.length === 1 ? "" : "s"
                }`
              : "Normalized Cloud Asset records"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Collection Timestamp</span>
            <Clock size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value kpi-value-sm">
            {isLoading && !inventory
              ? "Fetching..."
              : formatTimestamp(inventory?.collection_timestamp)}
          </div>
          <div className="kpi-meta" title={inventory?.collection_timestamp || ""}>
            {inventory?.collection_timestamp
              ? `UTC: ${inventory.collection_timestamp}`
              : "Last successful inventory sync"}
          </div>
        </div>
      </section>

      {isLoading && !inventory ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Collecting GCP Cloud Asset Inventory...</strong>
            <p className="card-subtitle">
              Querying the FastAPI inventory endpoint. Please wait.
            </p>
          </div>
        </section>
      ) : inventory ? (
        <>
          <section className="content-grid">
            <div className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Resource Types</h3>
                  <p className="card-subtitle">
                    Click a resource type to filter the inventory table
                  </p>
                </div>
                <Layers size={18} className="card-header-icon" />
              </div>

              {typeCounts.length === 0 ? (
                <div className="empty-state">
                  No resource types discovered in this collection.
                </div>
              ) : (
                <div className="type-chip-list">
                  <button
                    type="button"
                    className={`type-chip ${
                      selectedType === "ALL" ? "type-chip-active" : ""
                    }`}
                    onClick={() => setSelectedType("ALL")}
                  >
                    <span>All Types</span>
                    <span className="type-chip-count">{resources.length}</span>
                  </button>
                  {typeCounts.map((item) => (
                    <button
                      key={item.assetType}
                      type="button"
                      className={`type-chip ${
                        selectedType === item.assetType ? "type-chip-active" : ""
                      }`}
                      onClick={() => setSelectedType(item.assetType)}
                      title={item.assetType}
                    >
                      <span>{item.assetType}</span>
                      <span className="type-chip-count">{item.count}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Resources by Asset Type</h3>
                  <p className="card-subtitle">
                    Distribution across discovered GCP resource types
                  </p>
                </div>
              </div>

              {typeCounts.length === 0 ? (
                <div className="empty-state">
                  Chart will appear when resources are discovered.
                </div>
              ) : (
                <div className="chart-wrapper">
                  <ResponsiveContainer width="100%" height={220}>
                    <BarChart
                      data={typeCounts.slice(0, 8)}
                      margin={{ top: 10, right: 16, left: -12, bottom: 4 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis
                        dataKey="shortType"
                        tick={{ fill: "#94a3b8", fontSize: 12 }}
                        axisLine={{ stroke: "#1e293b" }}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fill: "#94a3b8", fontSize: 12 }}
                        axisLine={{ stroke: "#1e293b" }}
                        tickLine={false}
                      />
                      <Tooltip
                        cursor={{ fill: "rgba(56, 189, 248, 0.08)" }}
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          border: "1px solid #1e3a5f",
                          borderRadius: "8px",
                          color: "#e2e8f0",
                          fontSize: "13px",
                        }}
                      />
                      <Bar
                        dataKey="count"
                        name="Resources"
                        fill="#38bdf8"
                        radius={[6, 6, 0, 0]}
                        barSize={44}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </section>

          <section className="card">
            <div className="table-header-bar">
              <div>
                <h3 className="card-title">Discovered Resources</h3>
                <p className="card-subtitle">
                  Showing {filteredResources.length} of {resources.length}{" "}
                  resource{resources.length === 1 ? "" : "s"}
                </p>
              </div>

              <div className="search-controls">
                <div className="search-input-wrap">
                  <Search size={16} className="search-icon" />
                  <input
                    type="search"
                    className="search-input"
                    aria-label="Filter resources by display name, resource type, or state"
                    placeholder="Search display name, type, or state..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      className="search-clear-btn"
                      aria-label="Clear search"
                      onClick={() => setSearchQuery("")}
                    >
                      <X size={14} />
                    </button>
                  )}
                </div>
              </div>
            </div>

            {resources.length === 0 ? (
              <div className="empty-state">
                No GCP resources were returned for project{" "}
                <code>{inventory.project_id}</code>.
              </div>
            ) : filteredResources.length === 0 ? (
              <div className="empty-state empty-filter-state">
                <p>
                  No resources match{" "}
                  {searchQuery ? (
                    <>
                      search <code>{searchQuery}</code>
                    </>
                  ) : (
                    "the selected filter"
                  )}
                  .
                </p>
                <button
                  type="button"
                  className="refresh-btn"
                  onClick={() => {
                    setSearchQuery("");
                    setSelectedType("ALL");
                  }}
                >
                  Clear filters
                </button>
              </div>
            ) : (
              <div className="table-scroll">
                <table className="resource-table">
                  <thead>
                    <tr>
                      <th>Display Name</th>
                      <th>Resource Type</th>
                      <th>Location</th>
                      <th>State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredResources.map((res) => (
                      <tr key={res.name}>
                        <td>
                          <div className="resource-name-cell">
                            <span className="resource-display-name">
                              {res.display_name || res.name}
                            </span>
                            <span className="resource-full-name" title={res.name}>
                              {res.name}
                            </span>
                          </div>
                        </td>
                        <td>
                          <span className="asset-type-badge">
                            {res.asset_type}
                          </span>
                        </td>
                        <td>
                          <span className="location-cell">
                            <MapPin size={13} className="location-icon" />
                            <span>{res.location || "—"}</span>
                          </span>
                        </td>
                        <td>
                          <span className={getStateBadgeClass(res.state)}>
                            {res.state || "N/A"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : (
        !errorMessage && (
          <div className="card empty-state">
            No inventory data loaded yet. Click Refresh Inventory to query the
            backend.
          </div>
        )
      )}
    </div>
  );
}
