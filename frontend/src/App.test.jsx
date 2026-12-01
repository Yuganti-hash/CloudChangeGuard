import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import * as api from "./services/api";

describe("App GCP Inventory integration", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads live inventory, displays fields, filters via search, and refreshes", async () => {
    const initialInventory = {
      project_id: "cloudguardchange-516413",
      mode: "real",
      collection_timestamp: "2026-12-01T16:50:00Z",
      total_resource_count: 2,
      resource_types: [
        "serviceusage.googleapis.com/Service",
        "storage.googleapis.com/Bucket",
      ],
      resource_names: [
        "//serviceusage.googleapis.com/projects/123/services/cloudasset.googleapis.com",
        "//storage.googleapis.com/audit-bucket",
      ],
      locations: ["global", "us-central1"],
      resources: [
        {
          name: "//serviceusage.googleapis.com/projects/123/services/cloudasset.googleapis.com",
          display_name: "cloudasset.googleapis.com",
          asset_type: "serviceusage.googleapis.com/Service",
          location: "global",
          state: "ENABLED",
          project: "projects/123",
        },
        {
          name: "//storage.googleapis.com/audit-bucket",
          display_name: "audit-bucket",
          asset_type: "storage.googleapis.com/Bucket",
          location: "us-central1",
          state: null,
          project: "projects/123",
        },
      ],
    };

    const refreshedInventory = {
      ...initialInventory,
      total_resource_count: 3,
      resources: [
        ...initialInventory.resources,
        {
          name: "//compute.googleapis.com/projects/123/global/networks/default",
          display_name: "default-vpc",
          asset_type: "compute.googleapis.com/Network",
          location: "global",
          state: "ACTIVE",
          project: "projects/123",
        },
      ],
    };

    vi.spyOn(api, "fetchHealthStatus").mockResolvedValue({
      status: "healthy",
      service: "CloudChangeGuard API",
    });
    vi.spyOn(api, "fetchSystemInfo").mockResolvedValue({
      project_name: "CloudChangeGuard",
      backend_technology: "Python 3.11.9 / FastAPI",
      project_phase: "Phase 1 - Project Foundation Setup",
      available_modules: [
        {
          name: "Core API & Health Foundation",
          status: "active",
          phase: "Phase 1",
          description: "Core API",
        },
      ],
    });
    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-01T16:50:00Z",
      resources_scanned: 2,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });
    const invSpy = vi
      .spyOn(api, "fetchInventory")
      .mockResolvedValueOnce(initialInventory)
      .mockResolvedValueOnce(refreshedInventory);

    render(<App />);

    // Navigate to Cloud Resources page
    const navButtons = await screen.findAllByRole("button", {
      name: /Cloud Resources/i,
    });
    fireEvent.click(navButtons[0]);

    // Verify metadata and initial rows
    expect(
      await screen.findByText("cloudguardchange-516413")
    ).toBeInTheDocument();
    expect(screen.getByText("REAL MODE")).toBeInTheDocument();
    expect(screen.getByText("cloudasset.googleapis.com")).toBeInTheDocument();
    expect(screen.getByText("audit-bucket")).toBeInTheDocument();

    // Filter by state
    const searchInput = screen.getByPlaceholderText(
      /Search display name, type, or state/i
    );
    fireEvent.change(searchInput, { target: { value: "ENABLED" } });
    expect(screen.getByText("cloudasset.googleapis.com")).toBeInTheDocument();
    expect(screen.queryByText("audit-bucket")).not.toBeInTheDocument();

    // Clear search and test Refresh Inventory button
    fireEvent.change(searchInput, { target: { value: "" } });
    fireEvent.click(
      screen.getByRole("button", { name: /Refresh Inventory/i })
    );

    await waitFor(() => expect(invSpy).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("default-vpc")).toBeInTheDocument();
  });

  it("displays loading, empty, and API error states without falling back to mock data", async () => {
    let resolvePending;
    const pendingPromise = new Promise((resolve) => {
      resolvePending = resolve;
    });

    vi.spyOn(api, "fetchHealthStatus").mockResolvedValue({
      status: "healthy",
      service: "CloudChangeGuard API",
    });
    vi.spyOn(api, "fetchSystemInfo").mockResolvedValue({
      project_name: "CloudChangeGuard",
      backend_technology: "Python 3.11.9 / FastAPI",
      project_phase: "Phase 1",
      available_modules: [],
    });
    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-01T16:50:00Z",
      resources_scanned: 0,
      iam_policies_scanned: 0,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });

    const invSpy = vi
      .spyOn(api, "fetchInventory")
      .mockReturnValueOnce(pendingPromise)
      .mockResolvedValueOnce({
        project_id: "cloudguardchange-516413",
        mode: "real",
        collection_timestamp: "2026-12-01T16:50:00Z",
        total_resource_count: 0,
        resource_types: [],
        resource_names: [],
        locations: [],
        resources: [],
      })
      .mockRejectedValueOnce({
        response: {
          status: 503,
          data: {
            error: "gcp_authentication_error",
            detail: "ADC credentials are missing or expired.",
          },
        },
      });

    render(<App />);
    const navButtons = await screen.findAllByRole("button", {
      name: /Cloud Resources/i,
    });
    fireEvent.click(navButtons[0]);

    // 1. Loading state
    expect(
      await screen.findByText(/Collecting GCP Cloud Asset Inventory/i)
    ).toBeInTheDocument();

    // 2. Resolve pending promise -> empty state
    resolvePending({
      project_id: "cloudguardchange-516413",
      mode: "real",
      collection_timestamp: "2026-12-01T16:50:00Z",
      total_resource_count: 0,
      resource_types: [],
      resource_names: [],
      locations: [],
      resources: [],
    });
    // Actually trigger second call (mockResolvedValueOnce) for empty check, or wait for pending
    expect(
      await screen.findByText(/No GCP resources were returned/i)
    ).toBeInTheDocument();

    // 3. Refresh -> triggers second call (also empty), then third call -> API Error state
    fireEvent.click(
      screen.getByRole("button", { name: /Refresh Inventory/i })
    );
    await waitFor(() => expect(invSpy).toHaveBeenCalledTimes(2));

    fireEvent.click(
      screen.getByRole("button", { name: /Refresh Inventory/i })
    );
    await waitFor(() => expect(invSpy).toHaveBeenCalledTimes(3));

    expect(
      await screen.findByText(/ADC credentials are missing or expired/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Failed to Load GCP Inventory \(gcp_authentication_error\)/i)
    ).toBeInTheDocument();
    expect(screen.queryByText("MOCK MODE")).not.toBeInTheDocument();
  });

  it("renders Security Findings page with severity summary, evidence, empty, refresh, and error states", async () => {
    vi.spyOn(api, "fetchHealthStatus").mockResolvedValue({
      status: "healthy",
      service: "CloudChangeGuard API",
    });
    vi.spyOn(api, "fetchSystemInfo").mockResolvedValue({
      project_name: "CloudChangeGuard",
      backend_technology: "Python 3.11.9 / FastAPI",
      project_phase: "Phase 1",
      available_modules: [],
    });
    vi.spyOn(api, "fetchInventory").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      collection_timestamp: "2026-12-01T16:50:00Z",
      total_resource_count: 1,
      resource_types: ["cloudresourcemanager.googleapis.com/Project"],
      resource_names: ["//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413"],
      locations: ["global"],
      resources: [],
    });

    const secSpy = vi
      .spyOn(api, "fetchSecurityFindings")
      .mockResolvedValueOnce({
        project_id: "cloudguardchange-516413",
        mode: "real",
        scan_timestamp: "2026-12-01T17:55:00Z",
        resources_scanned: 26,
        iam_policies_scanned: 1,
        confirmed_finding_count: 1,
        insufficient_data_count: 0,
        severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 0, INFO: 0 },
        permission_gaps: [],
        findings: [
          {
            rule_id: "CCG-IAM-002",
            title: "Broad Primitive IAM Role Assignment",
            category: "IAM",
            severity: "MEDIUM",
            status: "CONFIRMED",
            risk_classification: "PRIVILEGE_HYGIENE_RISK",
            affected_resource:
              "//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413",
            asset_type: "cloudresourcemanager.googleapis.com/Project",
            evidence: {
              role: "roles/owner",
              members: ["user:yuguhatwar@gmail.com"],
            },
            explanation: "Primitive role grants broad project-wide permissions.",
            remediation: "Replace roles/owner with granular predefined roles.",
          },
        ],
      })
      .mockResolvedValueOnce({
        project_id: "cloudguardchange-516413",
        mode: "real",
        scan_timestamp: "2026-12-01T17:56:00Z",
        resources_scanned: 26,
        iam_policies_scanned: 1,
        confirmed_finding_count: 0,
        insufficient_data_count: 0,
        severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        permission_gaps: [],
        findings: [],
      })
      .mockRejectedValueOnce({
        response: {
          status: 403,
          data: {
            error: "gcp_permission_denied",
            detail: "Caller lacks cloudasset.assets.searchAllResources",
          },
        },
      });

    render(<App />);
    const secNav = await screen.findByRole("button", {
      name: /Security Findings/i,
    });
    fireEvent.click(secNav);

    expect(await screen.findByText("CCG-IAM-002")).toBeInTheDocument();
    expect(
      screen.getByText("Broad Primitive IAM Role Assignment")
    ).toBeInTheDocument();
    expect(screen.getByText("PRIVILEGE_HYGIENE_RISK")).toBeInTheDocument();
    expect(screen.getByText(/user:yuguhatwar@gmail\.com/i)).toBeInTheDocument();
    expect(
      screen.getByText(/Replace roles\/owner with granular predefined roles/i)
    ).toBeInTheDocument();

    // Refresh -> empty state
    fireEvent.click(screen.getByRole("button", { name: /Refresh Scan/i }));
    await waitFor(() => expect(secSpy).toHaveBeenCalledTimes(2));
    expect(
      await screen.findByText(/No security misconfigurations detected/i)
    ).toBeInTheDocument();

    // Refresh -> API error state (no mock fallback)
    fireEvent.click(screen.getByRole("button", { name: /Refresh Scan/i }));
    await waitFor(() => expect(secSpy).toHaveBeenCalledTimes(3));
    expect(
      await screen.findByText(/Security Scan Failed \(gcp_permission_denied\)/i)
    ).toBeInTheDocument();
    expect(screen.queryByText("MOCK MODE")).not.toBeInTheDocument();
  });
});
