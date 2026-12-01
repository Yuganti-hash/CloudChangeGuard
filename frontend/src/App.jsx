import React, { useCallback, useEffect, useState } from "react";
import Header from "./components/Header";
import Sidebar, { NAV_ITEMS } from "./components/Sidebar";
import CloudResourcesPage from "./pages/CloudResourcesPage";
import OverviewPage from "./pages/OverviewPage";
import SectionPlaceholderPage from "./pages/SectionPlaceholderPage";
import SecurityFindingsPage from "./pages/SecurityFindingsPage";
import {
  extractApiErrorMessage,
  fetchHealthStatus,
  fetchInventory,
  fetchSecurityFindings,
  fetchSystemInfo,
  getApiBaseUrl,
} from "./services/api";

export default function App() {
  const [activeSection, setActiveSection] = useState("overview");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [connectionState, setConnectionState] = useState("loading");
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [healthData, setHealthData] = useState(null);
  const [systemInfo, setSystemInfo] = useState(null);
  const [errorMessage, setErrorMessage] = useState("");

  const [inventoryData, setInventoryData] = useState(null);
  const [inventoryLoading, setInventoryLoading] = useState(true);
  const [inventoryError, setInventoryError] = useState("");
  const [inventoryErrorCode, setInventoryErrorCode] = useState("");

  const [securityData, setSecurityData] = useState(null);
  const [securityLoading, setSecurityLoading] = useState(true);
  const [securityError, setSecurityError] = useState("");
  const [securityErrorCode, setSecurityErrorCode] = useState("");

  const apiBaseUrl = getApiBaseUrl();

  const loadInventory = useCallback(async () => {
    setInventoryLoading(true);
    setInventoryError("");
    setInventoryErrorCode("");

    try {
      const data = await fetchInventory();
      setInventoryData(data);
    } catch (error) {
      setInventoryData(null);
      setInventoryErrorCode(error?.response?.data?.error || "");
      setInventoryError(
        extractApiErrorMessage(
          error,
          `Unable to reach ${apiBaseUrl}/api/v1/inventory.`
        )
      );
    } finally {
      setInventoryLoading(false);
    }
  }, [apiBaseUrl]);

  const loadSecurityFindings = useCallback(async () => {
    setSecurityLoading(true);
    setSecurityError("");
    setSecurityErrorCode("");

    try {
      const data = await fetchSecurityFindings();
      setSecurityData(data);
    } catch (error) {
      setSecurityData(null);
      setSecurityErrorCode(error?.response?.data?.error || "");
      setSecurityError(
        extractApiErrorMessage(
          error,
          `Unable to reach ${apiBaseUrl}/api/v1/security/findings.`
        )
      );
    } finally {
      setSecurityLoading(false);
    }
  }, [apiBaseUrl]);

  const loadBackendStatus = useCallback(async () => {
    setIsRefreshing(true);
    setConnectionState((prev) => (prev === "connected" ? prev : "loading"));
    setErrorMessage("");

    try {
      const health = await fetchHealthStatus();
      setHealthData(health);
      setConnectionState("connected");

      try {
        const info = await fetchSystemInfo();
        setSystemInfo(info);
      } catch {
        setSystemInfo(null);
      }
    } catch (error) {
      setHealthData(null);
      setSystemInfo(null);
      setConnectionState("disconnected");

      if (error?.response) {
        setErrorMessage(
          `Backend responded with HTTP ${error.response.status} on /health.`
        );
      } else {
        setErrorMessage(
          `Cannot reach ${apiBaseUrl}/health. Ensure FastAPI is running on port 8000.`
        );
      }
    } finally {
      setIsRefreshing(false);
    }
  }, [apiBaseUrl]);

  const handleGlobalRefresh = useCallback(async () => {
    await Promise.all([
      loadBackendStatus(),
      loadInventory(),
      loadSecurityFindings(),
    ]);
  }, [loadBackendStatus, loadInventory, loadSecurityFindings]);

  useEffect(() => {
    loadBackendStatus();
    loadInventory();
    loadSecurityFindings();
  }, [loadBackendStatus, loadInventory, loadSecurityFindings]);

  const activeNav =
    NAV_ITEMS.find((item) => item.id === activeSection) || NAV_ITEMS[0];

  return (
    <div className="app-shell">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        projectPhase={systemInfo?.project_phase}
        inventory={inventoryData}
      />

      <div className="main-shell">
        <Header
          activeLabel={activeNav.label}
          connectionState={connectionState}
          isRefreshing={isRefreshing || inventoryLoading || securityLoading}
          onRefresh={handleGlobalRefresh}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          apiBaseUrl={apiBaseUrl}
        />

        <main className="main-content">
          {activeSection === "overview" ? (
            <OverviewPage
              connectionState={connectionState}
              healthData={healthData}
              systemInfo={systemInfo}
              errorMessage={errorMessage}
              isLoading={connectionState === "loading" && isRefreshing}
              onRetry={handleGlobalRefresh}
              inventory={inventoryData}
              inventoryLoading={inventoryLoading}
              inventoryError={inventoryError}
              onNavigateToResources={() => setActiveSection("cloud-resources")}
            />
          ) : activeSection === "cloud-resources" ? (
            <CloudResourcesPage
              inventory={inventoryData}
              isLoading={inventoryLoading}
              errorMessage={inventoryError}
              errorCode={inventoryErrorCode}
              onRefresh={loadInventory}
            />
          ) : activeSection === "security-findings" ? (
            <SecurityFindingsPage
              scanResult={securityData}
              isLoading={securityLoading}
              errorMessage={securityError}
              errorCode={securityErrorCode}
              onRefresh={loadSecurityFindings}
            />
          ) : (
            <SectionPlaceholderPage
              sectionId={activeSection}
              apiBaseUrl={apiBaseUrl}
            />
          )}
        </main>
      </div>
    </div>
  );
}
