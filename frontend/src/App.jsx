import React, { useCallback, useEffect, useState } from "react";
import Header from "./components/Header";
import Sidebar, { NAV_ITEMS } from "./components/Sidebar";
import AttackPathsPage from "./pages/AttackPathsPage";
import ChangeAnalysisPage from "./pages/ChangeAnalysisPage";
import CloudResourcesPage from "./pages/CloudResourcesPage";
import OverviewPage from "./pages/OverviewPage";
import RecommendationsPage from "./pages/RecommendationsPage";
import SectionPlaceholderPage from "./pages/SectionPlaceholderPage";
import SecurityFindingsPage from "./pages/SecurityFindingsPage";
import SettingsPage from "./pages/SettingsPage";
import {
  analyzeTerraformPlan,
  extractApiErrorMessage,
  fetchAttackPaths,
  fetchHealthStatus,
  fetchInventory,
  fetchLatestChangeAnalysis,
  fetchRecommendations,
  fetchSecurityFindings,
  fetchSettings,
  fetchSystemInfo,
  getApiBaseUrl,
  resetSecurityPolicies,
  testCloudConnection,
  updateSecurityPolicies,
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

  const [attackPathsData, setAttackPathsData] = useState(null);
  const [attackPathsLoading, setAttackPathsLoading] = useState(true);
  const [attackPathsError, setAttackPathsError] = useState("");
  const [attackPathsErrorCode, setAttackPathsErrorCode] = useState("");

  const [changeAnalysisData, setChangeAnalysisData] = useState(null);
  const [changeAnalysisLoading, setChangeAnalysisLoading] = useState(false);
  const [changeAnalysisError, setChangeAnalysisError] = useState("");
  const [changeAnalysisErrorCode, setChangeAnalysisErrorCode] = useState("");

  const [recommendationsData, setRecommendationsData] = useState(null);
  const [recommendationsLoading, setRecommendationsLoading] = useState(true);
  const [recommendationsError, setRecommendationsError] = useState("");
  const [recommendationsErrorCode, setRecommendationsErrorCode] = useState("");

  const [settingsData, setSettingsData] = useState(null);
  const [settingsLoading, setSettingsLoading] = useState(true);
  const [settingsError, setSettingsError] = useState("");
  const [settingsErrorCode, setSettingsErrorCode] = useState("");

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

  const loadAttackPaths = useCallback(async () => {
    setAttackPathsLoading(true);
    setAttackPathsError("");
    setAttackPathsErrorCode("");

    try {
      const data = await fetchAttackPaths();
      setAttackPathsData(data);
    } catch (error) {
      setAttackPathsData(null);
      setAttackPathsErrorCode(error?.response?.data?.error || "");
      setAttackPathsError(
        extractApiErrorMessage(
          error,
          `Unable to reach ${apiBaseUrl}/api/v1/security/attack-paths.`
        )
      );
    } finally {
      setAttackPathsLoading(false);
    }
  }, [apiBaseUrl]);

  const handleAnalyzeTerraformPlan = useCallback(
    async (plan, baselineMode) => {
      setChangeAnalysisLoading(true);
      setChangeAnalysisError("");
      setChangeAnalysisErrorCode("");

      try {
        const result = await analyzeTerraformPlan(plan, baselineMode);
        setChangeAnalysisData(result);
      } catch (error) {
        setChangeAnalysisData(null);
        setChangeAnalysisErrorCode(error?.response?.data?.error || "");
        setChangeAnalysisError(
          extractApiErrorMessage(
            error,
            `Unable to reach ${apiBaseUrl}/api/v1/changes/analyze.`
          )
        );
      } finally {
        setChangeAnalysisLoading(false);
      }
    },
    [apiBaseUrl]
  );

  const handleRefreshLatestChangeAnalysis = useCallback(async () => {
    setChangeAnalysisLoading(true);
    setChangeAnalysisError("");
    setChangeAnalysisErrorCode("");

    try {
      const result = await fetchLatestChangeAnalysis();
      setChangeAnalysisData(result);
    } catch (error) {
      setChangeAnalysisData(null);
      setChangeAnalysisErrorCode(error?.response?.data?.error || "");
      setChangeAnalysisError(
        extractApiErrorMessage(
          error,
          `Unable to load latest analysis from ${apiBaseUrl}/api/v1/changes/latest.`
        )
      );
    } finally {
      setChangeAnalysisLoading(false);
    }
  }, [apiBaseUrl]);

  const loadRecommendations = useCallback(async () => {
    setRecommendationsLoading(true);
    setRecommendationsError("");
    setRecommendationsErrorCode("");

    try {
      const data = await fetchRecommendations();
      setRecommendationsData(data);
    } catch (error) {
      setRecommendationsData(null);
      setRecommendationsErrorCode(error?.response?.data?.error || "");
      setRecommendationsError(
        extractApiErrorMessage(
          error,
          `Unable to reach ${apiBaseUrl}/api/v1/recommendations.`
        )
      );
    } finally {
      setRecommendationsLoading(false);
    }
  }, [apiBaseUrl]);

  const loadSettings = useCallback(async () => {
    setSettingsLoading(true);
    setSettingsError("");
    setSettingsErrorCode("");

    try {
      const data = await fetchSettings();
      setSettingsData(data);
    } catch (error) {
      setSettingsData(null);
      setSettingsErrorCode(error?.response?.data?.error || "");
      setSettingsError(
        extractApiErrorMessage(
          error,
          `Unable to reach ${apiBaseUrl}/api/v1/settings.`
        )
      );
    } finally {
      setSettingsLoading(false);
    }
  }, [apiBaseUrl]);

  const handleSavePolicies = useCallback(
    async (policies) => {
      try {
        const res = await updateSecurityPolicies(policies);
        await loadSettings();
        return res;
      } catch (error) {
        throw new Error(
          extractApiErrorMessage(error, "Failed to update security policies.")
        );
      }
    },
    [loadSettings]
  );

  const handleResetPolicies = useCallback(async () => {
    try {
      const res = await resetSecurityPolicies();
      await loadSettings();
      return res;
    } catch (error) {
      throw new Error(
        extractApiErrorMessage(error, "Failed to reset security policies.")
      );
    }
  }, [loadSettings]);

  const handleTestCloudConnection = useCallback(async () => {
    try {
      const res = await testCloudConnection();
      await loadSettings();
      return res;
    } catch (error) {
      throw new Error(
        extractApiErrorMessage(error, "Failed to run cloud connection test.")
      );
    }
  }, [loadSettings]);

  const handleRunScanOperation = useCallback(
    async (operationId) => {
      if (operationId === "gcp_inventory") {
        await loadInventory();
      } else if (operationId === "security_findings") {
        await loadSecurityFindings();
      } else if (operationId === "attack_paths") {
        await loadAttackPaths();
      }
    },
    [loadInventory, loadSecurityFindings, loadAttackPaths]
  );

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
      loadAttackPaths(),
      loadRecommendations(),
      loadSettings(),
    ]);
  }, [
    loadBackendStatus,
    loadInventory,
    loadSecurityFindings,
    loadAttackPaths,
    loadRecommendations,
    loadSettings,
  ]);

  useEffect(() => {
    loadBackendStatus();
    loadInventory();
    loadSecurityFindings();
    loadAttackPaths();
    loadRecommendations();
    loadSettings();
  }, [
    loadBackendStatus,
    loadInventory,
    loadSecurityFindings,
    loadAttackPaths,
    loadRecommendations,
    loadSettings,
  ]);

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
          isRefreshing={
            isRefreshing ||
            inventoryLoading ||
            securityLoading ||
            attackPathsLoading ||
            recommendationsLoading
          }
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
          ) : activeSection === "change-analysis" ? (
            <ChangeAnalysisPage
              analysisResult={changeAnalysisData}
              isLoading={changeAnalysisLoading}
              errorMessage={changeAnalysisError}
              errorCode={changeAnalysisErrorCode}
              onAnalyzePlan={handleAnalyzeTerraformPlan}
              onRefreshLatest={handleRefreshLatestChangeAnalysis}
            />
          ) : activeSection === "attack-paths" ? (
            <AttackPathsPage
              analysisResult={attackPathsData}
              isLoading={attackPathsLoading}
              errorMessage={attackPathsError}
              errorCode={attackPathsErrorCode}
              onRefresh={loadAttackPaths}
            />
          ) : activeSection === "security-findings" ? (
            <SecurityFindingsPage
              scanResult={securityData}
              isLoading={securityLoading}
              errorMessage={securityError}
              errorCode={securityErrorCode}
              onRefresh={loadSecurityFindings}
            />
          ) : activeSection === "recommendations" ? (
            <RecommendationsPage
              recommendationsData={recommendationsData}
              isLoading={recommendationsLoading}
              errorMessage={recommendationsError}
              errorCode={recommendationsErrorCode}
              onRefresh={loadRecommendations}
            />
          ) : activeSection === "settings" ? (
            <SettingsPage
              settingsData={settingsData}
              isLoading={settingsLoading}
              errorMessage={settingsError}
              errorCode={settingsErrorCode}
              apiBaseUrl={apiBaseUrl}
              onRefreshSettings={loadSettings}
              onSavePolicies={handleSavePolicies}
              onResetPolicies={handleResetPolicies}
              onTestConnection={handleTestCloudConnection}
              onRunScanOperation={handleRunScanOperation}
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
