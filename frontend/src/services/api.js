import axios from "axios";

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.trim() || "http://127.0.0.1:8000";

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    "Content-Type": "application/json",
  },
});

export function getApiBaseUrl() {
  return API_BASE_URL;
}

export async function fetchHealthStatus() {
  const response = await apiClient.get("/health");
  return response.data;
}

export async function fetchSystemInfo() {
  const response = await apiClient.get("/api/v1/system/info");
  return response.data;
}

export async function fetchInventory(assetTypes = null) {
  const params = {};
  if (Array.isArray(assetTypes) && assetTypes.length > 0) {
    params.asset_types = assetTypes;
  }
  const response = await apiClient.get("/api/v1/inventory", { params });
  return response.data;
}

export async function fetchSecurityFindings() {
  const response = await apiClient.get("/api/v1/security/findings");
  return response.data;
}

export async function fetchAttackPaths() {
  const response = await apiClient.get("/api/v1/security/attack-paths");
  return response.data;
}

export async function analyzeTerraformPlan(plan, baselineMode = "gcp") {
  const response = await apiClient.post("/api/v1/changes/analyze", {
    plan,
    baseline_mode: baselineMode,
  });
  return response.data;
}

export async function fetchLatestChangeAnalysis() {
  const response = await apiClient.get("/api/v1/changes/latest");
  return response.data;
}

export async function fetchRecommendations() {
  const response = await apiClient.get("/api/v1/recommendations");
  return response.data;
}

export async function fetchSettings() {
  const response = await apiClient.get("/api/v1/settings");
  return response.data;
}

export async function updateSecurityPolicies(policies) {
  const response = await apiClient.put(
    "/api/v1/settings/security-policies",
    policies
  );
  return response.data;
}

export async function resetSecurityPolicies() {
  const response = await apiClient.post(
    "/api/v1/settings/security-policies/reset"
  );
  return response.data;
}

export async function testCloudConnection() {
  const response = await apiClient.post("/api/v1/settings/test-connection");
  return response.data;
}

export function extractApiErrorMessage(error, fallbackMessage) {
  if (error?.response?.data?.detail) {
    const detail = error.response.data.detail;
    if (typeof detail === "string") {
      return detail;
    }
    return JSON.stringify(detail);
  }
  if (error?.response) {
    return `Backend responded with HTTP ${error.response.status}.`;
  }
  if (error?.message) {
    return error.message;
  }
  return fallbackMessage;
}

export default apiClient;
