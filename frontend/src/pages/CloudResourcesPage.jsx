import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  Clock,
  Cloud,
  Database,
  Eye,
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
import CopyButton from "../components/CopyButton";
import TechnicalEvidencePanel from "../components/TechnicalEvidencePanel";
import {
  formatTimestamp,
  getFriendlyResourceName,
  getResourceCategory,
  getShortAssetType,
  maskEmailAddress,
  maskIdentitiesInText,
} from "../utils/formatters";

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

function getClassificationBadgeClass(classification) {
  const upper = (classification || "").toUpperCase();
  if (upper === "SAFE") return "classification-badge classification-safe";
  if (upper === "RISKY") return "classification-badge classification-risky";
  return "classification-badge classification-informational";
}

function getActionBadgeClass(action) {
  const upper = (action || "").toUpperCase();
  if (upper === "CREATED") return "action-badge action-added";
  if (upper === "DELETED") return "action-badge action-deleted";
  return "action-badge action-modified";
}

export default function CloudResourcesPage({
  inventory,
  isLoading,
  errorMessage,
  errorCode,
  onRefresh,
  scanHistory = null,
  changeHistory = null,
  historyLoading = false,
  historyError = "",
  selectedChangeEvent = null,
  liveEvents = null,
  isAdminView = false,
  onRefreshHistory = null,
  onInspectChangeEvent = null,
  onCloseChangeEvent = null,
}) {
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("ALL");
  const [selectedType, setSelectedType] = useState("ALL");
  const [selectedResource, setSelectedResource] = useState(null);
  const [historyClassificationFilter, setHistoryClassificationFilter] = useState("ALL");

  const resources = inventory?.resources || [];
  const resourceTypes = inventory?.resource_types || [];

  const categoryCounts = useMemo(() => {
    const counts = new Map();
    for (const res of resources) {
      const cat = getResourceCategory(res.asset_type);
      counts.set(cat, (counts.get(cat) || 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));
  }, [resources]);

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
      const cat = getResourceCategory(res.asset_type);
      if (selectedCategory !== "ALL" && cat !== selectedCategory) {
        return false;
      }
      if (selectedType !== "ALL" && res.asset_type !== selectedType) {
        return false;
      }
      if (!query) return true;
      const friendlyName = getFriendlyResourceName(res.name, res.display_name).toLowerCase();
      const fullName = (res.name || "").toLowerCase();
      const assetType = (res.asset_type || "").toLowerCase();
      const state = (res.state || "").toLowerCase();
      const location = (res.location || "").toLowerCase();
      return (
        friendlyName.includes(query) ||
        fullName.includes(query) ||
        assetType.includes(query) ||
        cat.toLowerCase().includes(query) ||
        location.includes(query) ||
        state.includes(query)
      );
    });
  }, [resources, searchQuery, selectedCategory, selectedType]);

  const modeLabel = inventory?.mode ? inventory.mode.toUpperCase() : "UNKNOWN";
  const isRealMode = modeLabel === "REAL";

  const changeItems = changeHistory?.items || [];
  const filteredChangeEvents = useMemo(() => {
    if (historyClassificationFilter === "ALL") return changeItems;
    return changeItems.filter(
      (ev) => (ev.classification || "").toUpperCase() === historyClassificationFilter
    );
  }, [changeItems, historyClassificationFilter]);

  const scanItems = scanHistory?.items || [];

  return (
    <div className="page-stack">
      <section className="inventory-toolbar card">
        <div className="inventory-toolbar-info">
          <div className="toolbar-title-row">
            <Cloud size={20} className="kpi-icon" />
            <h2 className="card-title">Cloud Resources &amp; Asset Inventory</h2>
            {inventory?.mode && (
              <span
                className={`mode-badge ${
                  isRealMode ? "mode-real" : "mode-mock"
                }`}
              >
                {isRealMode ? "LIVE GCP" : "SIMULATION"}
              </span>
            )}
          </div>
          <p className="card-subtitle">
            Automatically discovers and monitors your Google Cloud resources.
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
              Failed to Load Cloud Inventory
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
            <span className="kpi-label">Cloud Project</span>
            <FolderKanban size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value kpi-value-mono">
            {isLoading && !inventory
              ? "Loading..."
              : inventory?.project_id || "Unavailable"}
          </div>
          <div className="kpi-meta">Monitored Google Cloud scope</div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Discovery Mode</span>
            <ShieldCheck size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value">
            {isLoading && !inventory
              ? "Checking..."
              : isRealMode
              ? "Live Read-Only"
              : inventory?.mode
              ? modeLabel
              : "Unavailable"}
          </div>
          <div className="kpi-meta">
            {isRealMode
              ? "Connected via authorized read-only cloud credentials"
              : inventory?.mode === "mock"
              ? "Simulated sample inventory"
              : "Awaiting cloud inventory sync"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Total Resources</span>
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
              : "Normalized cloud asset records"}
          </div>
        </div>

        <div className="card kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Last Collected</span>
            <Clock size={18} className="kpi-icon" />
          </div>
          <div className="kpi-value kpi-value-sm">
            {isLoading && !inventory
              ? "Fetching..."
              : formatTimestamp(inventory?.collection_timestamp)}
          </div>
          <div className="kpi-meta">Last successful inventory refresh</div>
        </div>
      </section>

      {isLoading && !inventory ? (
        <section className="card loading-panel" role="status" aria-live="polite">
          <RefreshCw size={22} className="spin kpi-icon" />
          <div>
            <strong>Discovering Google Cloud Resources...</strong>
            <p className="card-subtitle">
              Retrieving normalized assets across IAM, Networking, Compute, and Storage.
            </p>
          </div>
        </section>
      ) : inventory ? (
        <>
          <section className="content-grid">
            <div className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Resource Categories &amp; Types</h3>
                  <p className="card-subtitle">
                    Filter resources by security domain or specific asset type
                  </p>
                </div>
                <Layers size={18} className="card-header-icon" />
              </div>

              {categoryCounts.length === 0 ? (
                <div className="empty-state">
                  No resource categories discovered in this collection.
                </div>
              ) : (
                <div className="rec-filter-rows">
                  <div className="type-chip-list" role="group" aria-label="Filter by resource category">
                    <button
                      type="button"
                      className={`type-chip ${
                        selectedCategory === "ALL" ? "type-chip-active" : ""
                      }`}
                      onClick={() => setSelectedCategory("ALL")}
                    >
                      <span>All Categories</span>
                      <span className="type-chip-count">{resources.length}</span>
                    </button>
                    {categoryCounts.map((item) => (
                      <button
                        key={item.category}
                        type="button"
                        className={`type-chip ${
                          selectedCategory === item.category ? "type-chip-active" : ""
                        }`}
                        onClick={() => setSelectedCategory(item.category)}
                      >
                        <span>{item.category}</span>
                        <span className="type-chip-count">{item.count}</span>
                      </button>
                    ))}
                  </div>

                  <div className="type-chip-list" role="group" aria-label="Filter by asset type">
                    <button
                      type="button"
                      className={`type-chip ${
                        selectedType === "ALL" ? "type-chip-active" : ""
                      }`}
                      onClick={() => setSelectedType("ALL")}
                    >
                      <span>All Asset Types</span>
                      <span className="type-chip-count">{typeCounts.length}</span>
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
                        <span>{item.shortType}</span>
                        <span className="type-chip-count">{item.count}</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="card">
              <div className="card-header">
                <div>
                  <h3 className="card-title">Resource Type Distribution</h3>
                  <p className="card-subtitle">
                    Breakdown across discovered Google Cloud resource types
                  </p>
                </div>
              </div>

              {typeCounts.length === 0 ? (
                <div className="empty-state">
                  Chart will appear when cloud resources are discovered.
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
                        barSize={40}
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
                    aria-label="Filter resources by display name, category, resource type, or state"
                    placeholder="Search name, category, type, or state..."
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
                No cloud resources were returned for project{" "}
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
                    "the selected filters"
                  )}
                  .
                </p>
                <button
                  type="button"
                  className="refresh-btn"
                  onClick={() => {
                    setSearchQuery("");
                    setSelectedCategory("ALL");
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
                      <th>Resource Name</th>
                      <th>Category</th>
                      <th>Type</th>
                      <th>Location</th>
                      <th>Status</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredResources.map((res) => {
                      const friendly = getFriendlyResourceName(res.name, res.display_name);
                      const category = getResourceCategory(res.asset_type);
                      const isSelected = selectedResource?.name === res.name;
                      return (
                        <tr
                          key={res.name}
                          className={isSelected ? "table-row-selected" : ""}
                        >
                          <td>
                            <div className="resource-name-cell">
                              <span className="resource-display-name">{friendly}</span>
                              <span className="kpi-meta">{res.project || inventory.project_id}</span>
                            </div>
                          </td>
                          <td>
                            <span className="classification-badge">{category}</span>
                          </td>
                          <td>
                            <span className="asset-type-badge" title={res.asset_type}>
                              {getShortAssetType(res.asset_type)}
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
                          <td>
                            <button
                              type="button"
                              className="refresh-btn"
                              onClick={() =>
                                setSelectedResource(isSelected ? null : res)
                              }
                            >
                              <Eye size={13} />
                              <span>{isSelected ? "Hide" : "Inspect"}</span>
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {selectedResource && (
              <div
                className="history-diff-panel"
                role="region"
                aria-label="Selected resource detail panel"
              >
                <div className="snippet-header">
                  <div>
                    <h4>
                      Resource Details:{" "}
                      {getFriendlyResourceName(
                        selectedResource.name,
                        selectedResource.display_name
                      )}
                    </h4>
                    <span className="kpi-meta">
                      Collected {formatTimestamp(inventory.collection_timestamp)}
                    </span>
                  </div>
                  <div className="action-btn-group">
                    <CopyButton
                      text={selectedResource.name}
                      label="Copy Resource ID"
                      copiedLabel="ID Copied"
                      className="refresh-btn"
                    />
                    <button
                      type="button"
                      className="refresh-btn"
                      onClick={() => setSelectedResource(null)}
                    >
                      Close
                    </button>
                  </div>
                </div>

                <dl className="meta-list settings-meta-grid" style={{ marginTop: "0.65rem" }}>
                  <div className="meta-row">
                    <dt>Category</dt>
                    <dd>{getResourceCategory(selectedResource.asset_type)}</dd>
                  </div>
                  <div className="meta-row">
                    <dt>Asset Type</dt>
                    <dd><code>{selectedResource.asset_type}</code></dd>
                  </div>
                  <div className="meta-row">
                    <dt>Location</dt>
                    <dd>{selectedResource.location || "—"}</dd>
                  </div>
                  <div className="meta-row">
                    <dt>Status</dt>
                    <dd>{selectedResource.state || "N/A"}</dd>
                  </div>
                  <div className="meta-row" style={{ gridColumn: "1 / -1" }}>
                    <dt>Full Resource Identifier</dt>
                    <dd><code className="finding-resource-code">{selectedResource.name}</code></dd>
                  </div>
                </dl>

                <div style={{ marginTop: "0.85rem" }}>
                  <TechnicalEvidencePanel
                    title="Technical Evidence"
                    data={selectedResource}
                    isAdminView={isAdminView}
                    summaryItems={[
                      {
                        key: "display",
                        label: "Friendly Name",
                        value: getFriendlyResourceName(
                          selectedResource.name,
                          selectedResource.display_name
                        ),
                      },
                      {
                        key: "project",
                        label: "Project Scope",
                        value: selectedResource.project || inventory.project_id,
                      },
                    ]}
                  />
                </div>
              </div>
            )}
          </section>
        </>
      ) : (
        !errorMessage && (
          <div className="card empty-state">
            No cloud inventory loaded yet. Click <strong>Refresh Inventory</strong> to
            discover your Google Cloud resources.
          </div>
        )
      )}

      {(scanHistory || changeHistory || historyLoading || historyError) && (
        <section className="card" aria-label="Historical scan and change events">
          <div className="card-header">
            <div>
              <h3 className="card-title">Historical Snapshots &amp; Cloud Change History</h3>
              <p className="card-subtitle">
                Persisted posture scans and recorded configuration changes across your cloud environment
              </p>
              {liveEvents?.consumer && (
                <p className="kpi-meta" style={{ marginTop: "0.35rem" }}>
                  Real-Time Monitor:{" "}
                  <strong>
                    {liveEvents.consumer.running
                      ? "Active"
                      : liveEvents.consumer.enabled
                      ? "Standby"
                      : "Manual Mode"}
                  </strong>{" "}
                  · Events Processed: {liveEvents.consumer.messages_processed} · Duplicates
                  Filtered: {liveEvents.consumer.duplicates_skipped}
                </p>
              )}
            </div>
            {onRefreshHistory && (
              <button
                type="button"
                className="refresh-btn"
                onClick={onRefreshHistory}
                disabled={historyLoading}
              >
                <RefreshCw size={14} className={historyLoading ? "spin" : ""} />
                <span>Refresh History</span>
              </button>
            )}
          </div>

          {historyError && (
            <p className="kpi-meta" role="note">
              {historyError}
            </p>
          )}

          {scanItems.length > 0 && (
            <div style={{ marginTop: "0.85rem" }}>
              <h4 style={{ margin: "0 0 0.5rem", fontSize: "0.9rem" }}>
                Recent Scan Runs ({scanHistory?.total ?? scanItems.length})
              </h4>
              <div className="table-scroll">
                <table className="resource-table">
                  <thead>
                    <tr>
                      <th>Started</th>
                      <th>Scan Scope</th>
                      <th>Mode</th>
                      <th>Status</th>
                      <th>Resources</th>
                      <th>Changes Detected</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanItems.map((scan) => (
                      <tr key={scan.id}>
                        <td>{formatTimestamp(scan.started_at)}</td>
                        <td>
                          <span className="asset-type-badge">{scan.scan_type}</span>
                        </td>
                        <td>{String(scan.scan_mode || "").toUpperCase()}</td>
                        <td>
                          <span
                            className={getStateBadgeClass(
                              scan.status === "succeeded" ? "ACTIVE" : "DISABLED"
                            )}
                          >
                            {scan.status}
                          </span>
                        </td>
                        <td>{scan.resource_count}</td>
                        <td>{scan.change_event_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div style={{ marginTop: "1.1rem" }}>
            <div className="table-header-bar" style={{ marginBottom: "0.65rem" }}>
              <div>
                <h4 style={{ margin: 0, fontSize: "0.9rem" }}>
                  Persisted Cloud Change Events ({filteredChangeEvents.length})
                </h4>
              </div>
              <div className="severity-strip" role="group" aria-label="Filter change classification">
                {["ALL", "RISKY", "SAFE", "INFORMATIONAL"].map((cls) => (
                  <button
                    key={cls}
                    type="button"
                    className={`type-chip ${
                      historyClassificationFilter === cls ? "type-chip-active" : ""
                    }`}
                    onClick={() => setHistoryClassificationFilter(cls)}
                  >
                    {cls}
                  </button>
                ))}
              </div>
            </div>

            {filteredChangeEvents.length === 0 ? (
              <p className="kpi-meta">
                No persisted resource change events recorded for this filter yet.
              </p>
            ) : (
              <div className="table-scroll">
                <table className="resource-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Resource</th>
                      <th>Actor</th>
                      <th>Action</th>
                      <th>Classification</th>
                      <th>Risk Delta</th>
                      <th>Summary</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredChangeEvents.map((ev) => {
                      const reason =
                        ev.diff_summary?.classification_reasons?.[0] ||
                        "Recorded snapshot comparison.";
                      return (
                        <tr key={ev.id}>
                          <td>{formatTimestamp(ev.event_timestamp)}</td>
                          <td>
                            <div className="resource-name-cell">
                              <span className="resource-display-name">
                                {getFriendlyResourceName(ev.resource_name, ev.display_name)}
                              </span>
                              <span className="kpi-meta">
                                {getShortAssetType(ev.asset_type)}
                              </span>
                            </div>
                          </td>
                          <td>
                            {ev.actor_email
                              ? maskEmailAddress(ev.actor_email, isAdminView)
                              : "—"}
                          </td>
                          <td>
                            <span className={getActionBadgeClass(ev.action)}>
                              {ev.action}
                            </span>
                          </td>
                          <td>
                            <span className={getClassificationBadgeClass(ev.classification)}>
                              {ev.classification}
                            </span>
                          </td>
                          <td>{ev.risk_delta > 0 ? `+${ev.risk_delta}` : ev.risk_delta}</td>
                          <td>{maskIdentitiesInText(reason, isAdminView)}</td>
                          <td>
                            {onInspectChangeEvent && (
                              <button
                                type="button"
                                className="refresh-btn"
                                onClick={() => onInspectChangeEvent(ev.id)}
                              >
                                View Diff
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {selectedChangeEvent && (
            <div className="history-diff-panel" role="region" aria-label="Change event before and after state">
              <div className="snippet-header">
                <div>
                  <h4>
                    Snapshot Diff:{" "}
                    {getFriendlyResourceName(
                      selectedChangeEvent.resource_name,
                      selectedChangeEvent.display_name
                    )}{" "}
                    ({selectedChangeEvent.action})
                  </h4>
                  <span className="kpi-meta">
                    Actor:{" "}
                    {selectedChangeEvent.actor_email
                      ? maskEmailAddress(selectedChangeEvent.actor_email, isAdminView)
                      : "System / Unattributed"}
                  </span>
                </div>
                <div className="action-btn-group">
                  <CopyButton
                    text={selectedChangeEvent.resource_name}
                    label="Copy Resource ID"
                    copiedLabel="ID Copied"
                    className="refresh-btn"
                  />
                  {onCloseChangeEvent && (
                    <button
                      type="button"
                      className="refresh-btn"
                      onClick={onCloseChangeEvent}
                    >
                      Close Diff
                    </button>
                  )}
                </div>
              </div>

              <div className="history-diff-grid">
                <div className="finding-evidence-box">
                  <h4>Before Configuration</h4>
                  <TechnicalEvidencePanel
                    title="Before State JSON"
                    data={selectedChangeEvent.before_state}
                    isAdminView={isAdminView}
                    emptyMessage="None (newly created resource)"
                  />
                </div>
                <div className="finding-evidence-box">
                  <h4>After Configuration</h4>
                  <TechnicalEvidencePanel
                    title="After State JSON"
                    data={selectedChangeEvent.after_state}
                    isAdminView={isAdminView}
                    emptyMessage="None (resource deleted)"
                  />
                </div>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
