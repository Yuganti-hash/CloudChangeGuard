import React, { useCallback, useEffect, useRef, useState } from "react";
import Header from "./components/Header";
import Sidebar, { ADMIN_NAV_ITEMS, NAV_ITEMS } from "./components/Sidebar";
import AboutStatusPage from "./pages/AboutStatusPage";
import AdminDiagnosticsPage from "./pages/AdminDiagnosticsPage";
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
  fetchChangeEventDetail,
  fetchChangeHistory,
  fetchHealthStatus,
  fetchInventory,
  fetchLatestChangeAnalysis,
  fetchRecentRealtimeEvents,
  fetchRecommendations,
  fetchScanHistory,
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
  const [isAdminView, setIsAdminView] = useState(false);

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
  const [securityLoading, setSecurityLoading] = useState(false);
  const [securityError, setSecurityError] = useState("");
  const [securityErrorCode, setSecurityErrorCode] = useState("");

  const [attackPathsData, setAttackPathsData] = useState(null);
  const [attackPathsLoading, setAttackPathsLoading] = useState(false);
  const [attackPathsError, setAttackPathsError] = useState("");
  const [attackPathsErrorCode, setAttackPathsErrorCode] = useState("");

  const [changeAnalysisData, setChangeAnalysisData] = useState(null);
  const [changeAnalysisLoading, setChangeAnalysisLoading] = useState(false);
  const [changeAnalysisError, setChangeAnalysisError] = useState("");
  const [changeAnalysisErrorCode, setChangeAnalysisErrorCode] = useState("");

  const [recommendationsData, setRecommendationsData] = useState(null);
  const [recommendationsLoading, setRecommendationsLoading] = useState(false);
  const [recommendationsError, setRecommendationsError] = useState("");
  const [recommendationsErrorCode, setRecommendationsErrorCode] = useState("");

  const [settingsData, setSettingsData] = useState(null);
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [settingsError, setSettingsError] = useState("");
  const [settingsErrorCode, setSettingsErrorCode] = useState("");

  const [scanHistoryData, setScanHistoryData] = useState(null);
  const [changeHistoryData, setChangeHistoryData] = useState(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [selectedChangeEvent, setSelectedChangeEvent] = useState(null);
  const [liveEventsData, setLiveEventsData] = useState(null);
  const [liveEventsLoading, setLiveEventsLoading] = useState(false);
  const [liveEventsError, setLiveEventsError] = useState("");

  const requestedSectionsRef = useRef(new Set(["overview"]));
  const historyLoadedRef = useRef(false);
  const liveEventsLoadedRef = useRef(false);
  const overviewPostureInitRef = useRef(false);

  const apiBaseUrl = getApiBaseUrl();

  const loadInventory = useCallback(async (refresh = false) => {
    const forceRefresh = refresh === true;
    requestedSectionsRef.current.add("cloud-resources");
    setInventoryLoading(true);
    setInventoryError("");
    setInventoryErrorCode("");

    try {
      const data = forceRefresh
        ? await fetchInventory(null, true)
        : await fetchInventory();
      setInventoryData(data);
      return data;
    } catch (error) {
      setInventoryData(null);
      setInventoryErrorCode(error?.response?.data?.error || "");
      setInventoryError(
        extractApiErrorMessage(
          error,
          "Unable to retrieve cloud asset inventory. Please verify service connectivity and retry."
        )
      );
      return null;
    } finally {
      setInventoryLoading(false);
    }
  }, []);

  const loadSecurityFindings = useCallback(async (refresh = false) => {
    const forceRefresh = refresh === true;
    requestedSectionsRef.current.add("security-findings");
    setSecurityLoading(true);
    setSecurityError("");
    setSecurityErrorCode("");

    try {
      const data = forceRefresh
        ? await fetchSecurityFindings(true)
        : await fetchSecurityFindings();
      setSecurityData(data);
      return data;
    } catch (error) {
      setSecurityData(null);
      setSecurityErrorCode(error?.response?.data?.error || "");
      setSecurityError(
        extractApiErrorMessage(
          error,
          "Unable to evaluate security findings right now. Please try again."
        )
      );
      return null;
    } finally {
      setSecurityLoading(false);
    }
  }, []);

  const loadAttackPaths = useCallback(async (refresh = false) => {
    const forceRefresh = refresh === true;
    requestedSectionsRef.current.add("attack-paths");
    setAttackPathsLoading(true);
    setAttackPathsError("");
    setAttackPathsErrorCode("");

    try {
      const data = forceRefresh
        ? await fetchAttackPaths(true)
        : await fetchAttackPaths();
      setAttackPathsData(data);
      return data;
    } catch (error) {
      setAttackPathsData(null);
      setAttackPathsErrorCode(error?.response?.data?.error || "");
      setAttackPathsError(
        extractApiErrorMessage(
          error,
          "Unable to compute attack-path risks right now. Please try again."
        )
      );
      return null;
    } finally {
      setAttackPathsLoading(false);
    }
  }, []);

  const handleAnalyzeTerraformPlan = useCallback(async (plan, baselineMode) => {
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
          "Unable to analyze the submitted Terraform plan. Check the JSON input and retry."
        )
      );
    } finally {
      setChangeAnalysisLoading(false);
    }
  }, []);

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
          "No previous change analysis run is available to display yet."
        )
      );
    } finally {
      setChangeAnalysisLoading(false);
    }
  }, []);

  const loadRecommendations = useCallback(async (refresh = false) => {
    const forceRefresh = refresh === true;
    requestedSectionsRef.current.add("recommendations");
    setRecommendationsLoading(true);
    setRecommendationsError("");
    setRecommendationsErrorCode("");

    try {
      const data = forceRefresh
        ? await fetchRecommendations(true)
        : await fetchRecommendations();
      setRecommendationsData(data);
    } catch (error) {
      setRecommendationsData(null);
      setRecommendationsErrorCode(error?.response?.data?.error || "");
      setRecommendationsError(
        extractApiErrorMessage(
          error,
          "Unable to generate security recommendations right now. Please retry."
        )
      );
    } finally {
      setRecommendationsLoading(false);
    }
  }, []);

  const loadSettings = useCallback(async () => {
    requestedSectionsRef.current.add("settings");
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
          "Unable to load platform configuration settings right now."
        )
      );
    } finally {
      setSettingsLoading(false);
    }
  }, []);

  const loadCloudHistory = useCallback(async () => {
    historyLoadedRef.current = true;
    liveEventsLoadedRef.current = true;
    setHistoryLoading(true);
    setLiveEventsLoading(true);
    setHistoryError("");
    setLiveEventsError("");

    try {
      const [scansRes, changesRes, liveRes] = await Promise.all([
        fetchScanHistory({ limit: 10 }),
        fetchChangeHistory({ limit: 20 }),
        fetchRecentRealtimeEvents(20).catch(() => null),
      ]);
      setScanHistoryData(scansRes || null);
      setChangeHistoryData(changesRes || null);
      if (liveRes) {
        setLiveEventsData(liveRes);
      }
    } catch (error) {
      setHistoryError(
        extractApiErrorMessage(
          error,
          "Scan and change history is currently unavailable."
        )
      );
    } finally {
      setHistoryLoading(false);
      setLiveEventsLoading(false);
    }
  }, []);

  const loadLiveEvents = useCallback(async () => {
    liveEventsLoadedRef.current = true;
    setLiveEventsLoading(true);
    setLiveEventsError("");

    try {
      const liveRes = await fetchRecentRealtimeEvents(20);
      setLiveEventsData(liveRes || null);
    } catch (error) {
      setLiveEventsError(
        extractApiErrorMessage(
          error,
          "Real-time cloud change monitoring stream is currently unavailable."
        )
      );
    } finally {
      setLiveEventsLoading(false);
    }
  }, []);

  const handleInspectChangeEvent = useCallback(async (eventId) => {
    try {
      const detail = await fetchChangeEventDetail(eventId);
      setSelectedChangeEvent(detail);
    } catch (error) {
      setHistoryError(
        extractApiErrorMessage(error, "Failed to load change event detail.")
      );
    }
  }, []);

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
        extractApiErrorMessage(error, "Failed to verify cloud connection.")
      );
    }
  }, [loadSettings]);

  const handleRunScanOperation = useCallback(
    async (operationId) => {
      if (operationId === "gcp_inventory") {
        await loadInventory(true);
      } else if (operationId === "security_findings") {
        await loadSecurityFindings(true);
      } else if (operationId === "attack_paths") {
        await loadAttackPaths(true);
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
          `CloudChangeGuard monitoring services returned an unexpected error (status ${error.response.status}).`
        );
      } else {
        setErrorMessage(
          "Unable to connect to CloudChangeGuard monitoring services. Verify the service is running and try again."
        );
      }
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  const loadOverviewPosture = useCallback(
    async (forceRefresh = false) => {
      await loadSecurityFindings(forceRefresh);
      await loadAttackPaths(false);
      await Promise.all([
        fetchRecentRealtimeEvents(10)
          .then((res) => {
            if (res) setLiveEventsData(res);
          })
          .catch(() => null),
        fetchChangeHistory({ limit: 5 })
          .then((res) => {
            if (res) setChangeHistoryData(res);
          })
          .catch(() => null),
      ]);
    },
    [loadSecurityFindings, loadAttackPaths]
  );

  const handleGlobalRefresh = useCallback(async () => {
    const tasks = [loadBackendStatus()];
    if (activeSection === "overview") {
      tasks.push(
        loadInventory(true).then(() => loadOverviewPosture(false))
      );
    } else if (activeSection === "cloud-resources") {
      tasks.push(loadInventory(true), loadCloudHistory());
    } else if (activeSection === "security-findings") {
      tasks.push(loadSecurityFindings(true));
    } else if (activeSection === "attack-paths") {
      tasks.push(loadAttackPaths(true));
    } else if (activeSection === "recommendations") {
      tasks.push(loadRecommendations(true));
    } else if (activeSection === "settings") {
      tasks.push(loadSettings());
    } else if (activeSection === "change-analysis") {
      tasks.push(handleRefreshLatestChangeAnalysis(), loadLiveEvents());
    } else if (activeSection === "admin-diagnostics") {
      tasks.push(loadLiveEvents());
    }
    await Promise.all(tasks);
  }, [
    activeSection,
    loadBackendStatus,
    loadCloudHistory,
    loadInventory,
    loadOverviewPosture,
    loadSecurityFindings,
    loadAttackPaths,
    loadRecommendations,
    loadSettings,
    handleRefreshLatestChangeAnalysis,
    loadLiveEvents,
  ]);

  useEffect(() => {
    let cancelled = false;
    loadBackendStatus();
    loadInventory(false).then(async (invData) => {
      if (cancelled || overviewPostureInitRef.current || !invData) return;
      overviewPostureInitRef.current = true;
      await loadOverviewPosture(false);
    });
    return () => {
      cancelled = true;
    };
  }, [loadBackendStatus, loadInventory, loadOverviewPosture]);

  useEffect(() => {
    if (activeSection === "cloud-resources" && !historyLoadedRef.current) {
      loadCloudHistory();
    } else if (
      (activeSection === "change-analysis" || activeSection === "admin-diagnostics") &&
      !liveEventsLoadedRef.current
    ) {
      loadLiveEvents();
    }

    if (requestedSectionsRef.current.has(activeSection)) {
      return;
    }

    if (activeSection === "cloud-resources") {
      if (!inventoryData && !inventoryLoading) {
        loadInventory(false);
      } else {
        requestedSectionsRef.current.add("cloud-resources");
      }
    } else if (activeSection === "security-findings") {
      loadSecurityFindings(false);
    } else if (activeSection === "attack-paths") {
      loadAttackPaths(false);
    } else if (activeSection === "recommendations") {
      loadRecommendations(false);
    } else if (activeSection === "settings") {
      loadSettings();
    }
  }, [
    activeSection,
    inventoryData,
    inventoryLoading,
    loadCloudHistory,
    loadLiveEvents,
    loadInventory,
    loadSecurityFindings,
    loadAttackPaths,
    loadRecommendations,
    loadSettings,
  ]);

  const allNavItems = [...NAV_ITEMS, ...ADMIN_NAV_ITEMS];
  const activeNav =
    allNavItems.find((item) => item.id === activeSection) || NAV_ITEMS[0];

  return (
    <div className="app-shell">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        inventory={inventoryData}
        liveEvents={liveEventsData}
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
          isAdminView={isAdminView}
          onToggleAdminView={() => setIsAdminView((prev) => !prev)}
        />

        <main className="main-content">
          {activeSection === "overview" ? (
            <OverviewPage
              connectionState={connectionState}
              systemInfo={systemInfo}
              errorMessage={errorMessage}
              isLoading={connectionState === "loading" && isRefreshing}
              onRetry={handleGlobalRefresh}
              inventory={inventoryData}
              inventoryLoading={inventoryLoading}
              inventoryError={inventoryError}
              securityData={securityData}
              securityLoading={securityLoading}
              attackPathsData={attackPathsData}
              attackPathsLoading={attackPathsLoading}
              changeHistoryData={changeHistoryData}
              liveEventsData={liveEventsData}
              isAdminView={isAdminView}
              onNavigate={setActiveSection}
              onRefreshPosture={() => loadOverviewPosture(true)}
            />
          ) : activeSection === "cloud-resources" ? (
            <CloudResourcesPage
              inventory={inventoryData}
              isLoading={inventoryLoading}
              errorMessage={inventoryError}
              errorCode={inventoryErrorCode}
              onRefresh={async () => {
                await loadInventory(true);
                await loadCloudHistory();
              }}
              scanHistory={scanHistoryData}
              changeHistory={changeHistoryData}
              historyLoading={historyLoading}
              historyError={historyError}
              selectedChangeEvent={selectedChangeEvent}
              liveEvents={liveEventsData}
              isAdminView={isAdminView}
              onRefreshHistory={loadCloudHistory}
              onInspectChangeEvent={handleInspectChangeEvent}
              onCloseChangeEvent={() => setSelectedChangeEvent(null)}
            />
          ) : activeSection === "change-analysis" ? (
            <ChangeAnalysisPage
              analysisResult={changeAnalysisData}
              isLoading={changeAnalysisLoading}
              errorMessage={changeAnalysisError}
              errorCode={changeAnalysisErrorCode}
              onAnalyzePlan={handleAnalyzeTerraformPlan}
              onRefreshLatest={handleRefreshLatestChangeAnalysis}
              liveEvents={liveEventsData}
              liveEventsLoading={liveEventsLoading}
              liveEventsError={liveEventsError}
              onRefreshLiveEvents={loadLiveEvents}
              isAdminView={isAdminView}
            />
          ) : activeSection === "attack-paths" ? (
            <AttackPathsPage
              analysisResult={attackPathsData}
              isLoading={attackPathsLoading}
              errorMessage={attackPathsError}
              errorCode={attackPathsErrorCode}
              onRefresh={() => loadAttackPaths(true)}
              isAdminView={isAdminView}
            />
          ) : activeSection === "security-findings" ? (
            <SecurityFindingsPage
              scanResult={securityData}
              isLoading={securityLoading}
              errorMessage={securityError}
              errorCode={securityErrorCode}
              onRefresh={() => loadSecurityFindings(true)}
              isAdminView={isAdminView}
            />
          ) : activeSection === "recommendations" ? (
            <RecommendationsPage
              recommendationsData={recommendationsData}
              isLoading={recommendationsLoading}
              errorMessage={recommendationsError}
              errorCode={recommendationsErrorCode}
              onRefresh={() => loadRecommendations(true)}
              isAdminView={isAdminView}
            />
          ) : activeSection === "settings" ? (
            <SettingsPage
              settingsData={settingsData}
              isLoading={settingsLoading}
              errorMessage={settingsError}
              errorCode={settingsErrorCode}
              onRefreshSettings={loadSettings}
              onSavePolicies={handleSavePolicies}
              onResetPolicies={handleResetPolicies}
              onTestConnection={handleTestCloudConnection}
              onRunScanOperation={handleRunScanOperation}
              isAdminView={isAdminView}
            />
          ) : activeSection === "about-status" ? (
            <AboutStatusPage
              systemInfo={systemInfo}
              healthData={healthData}
              isLoading={isRefreshing && !systemInfo}
            />
          ) : activeSection === "admin-diagnostics" ? (
            <AdminDiagnosticsPage
              isAdminView={isAdminView}
              onEnableAdminView={() => setIsAdminView(true)}
              apiBaseUrl={apiBaseUrl}
              healthData={healthData}
              systemInfo={systemInfo}
              liveEvents={liveEventsData}
              onRefreshDiagnostics={() => Promise.all([loadBackendStatus(), loadLiveEvents()])}
              isRefreshing={isRefreshing || liveEventsLoading}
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
