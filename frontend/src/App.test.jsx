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
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-01T16:50:00Z",
      resources_analyzed: 2,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    vi.spyOn(api, "fetchRecommendations").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      generated_at: "2026-12-01T16:50:00Z",
      resources_scanned: 2,
      iam_policies_scanned: 1,
      summary: { total_recommendations: 0, open_count: 0, in_progress_count: 0, resolved_count: 0, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, info_count: 0 },
      status_tracking_note: "Session scan tracking.",
      permission_gaps: [],
      recommendations: [],
    });
    vi.spyOn(api, "fetchSettings").mockResolvedValue({
      cloud_provider: {
        cloud_provider: "Google Cloud Platform",
        gcp_project_id: "cloudguardchange-516413",
        connection_status: "untested",
        authentication_method: "Windows Application Default Credentials (ADC)",
        inventory_mode: "real",
        backend_service: "CloudChangeGuard API",
        last_successful_inventory_scan: null,
        status_detail: "Untested",
      },
      security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      default_security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      is_modified_from_defaults: false,
      persistence_mode: "in_memory_runtime",
      persistence_note: "Resets on restart.",
      risk_analysis: {
        editable: false,
        risk_index_formula: "Formula",
        finding_severity_weights: {},
        attack_path_score_components: {},
        severity_definitions: {},
        unknown_terraform_handling: "Unknown",
        insufficient_evidence_handling: "Insufficient",
      },
      scan_operations: [],
      integrations: [],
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
    expect(screen.getByText("LIVE GCP")).toBeInTheDocument();
    expect(screen.getByText("cloudasset.googleapis.com")).toBeInTheDocument();
    expect(screen.getByText("audit-bucket")).toBeInTheDocument();

    // Verify category filtering and detail panel + Copy Resource ID
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true,
    });
    const inspectBtns = screen.getAllByRole("button", { name: /^Inspect$/i });
    fireEvent.click(inspectBtns[0]);
    expect(
      await screen.findByRole("region", { name: /Selected resource detail panel/i })
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Copy Resource ID/i }));
    await waitFor(() => expect(writeTextMock).toHaveBeenCalled());

    // Filter by state
    const searchInput = screen.getByPlaceholderText(
      /Search name, category, type, or state/i
    );
    fireEvent.change(searchInput, { target: { value: "ENABLED" } });
    expect(screen.getAllByText("cloudasset.googleapis.com").length).toBeGreaterThanOrEqual(1);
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
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-01T16:50:00Z",
      resources_analyzed: 0,
      iam_policies_analyzed: 0,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    vi.spyOn(api, "fetchRecommendations").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      generated_at: "2026-12-01T16:50:00Z",
      resources_scanned: 0,
      iam_policies_scanned: 0,
      summary: { total_recommendations: 0, open_count: 0, in_progress_count: 0, resolved_count: 0, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, info_count: 0 },
      status_tracking_note: "Session scan tracking.",
      permission_gaps: [],
      recommendations: [],
    });
    vi.spyOn(api, "fetchSettings").mockResolvedValue({
      cloud_provider: {
        cloud_provider: "Google Cloud Platform",
        gcp_project_id: "cloudguardchange-516413",
        connection_status: "untested",
        authentication_method: "ADC",
        inventory_mode: "real",
        backend_service: "CloudChangeGuard API",
        last_successful_inventory_scan: null,
        status_detail: "Untested",
      },
      security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      default_security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      is_modified_from_defaults: false,
      persistence_mode: "in_memory_runtime",
      persistence_note: "Resets on restart.",
      risk_analysis: {
        editable: false,
        risk_index_formula: "Formula",
        finding_severity_weights: {},
        attack_path_score_components: {},
        severity_definitions: {},
        unknown_terraform_handling: "Unknown",
        insufficient_evidence_handling: "Insufficient",
      },
      scan_operations: [],
      integrations: [],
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
      await screen.findByText(/Discovering Google Cloud Resources/i)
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
      await screen.findByText(/No cloud resources were returned/i)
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
      screen.getByText(/Failed to Load Cloud Inventory \(gcp_authentication_error\)/i)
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
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-01T16:50:00Z",
      resources_analyzed: 1,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    vi.spyOn(api, "fetchRecommendations").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      generated_at: "2026-12-01T16:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      summary: { total_recommendations: 0, open_count: 0, in_progress_count: 0, resolved_count: 0, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, info_count: 0 },
      status_tracking_note: "Session scan tracking.",
      permission_gaps: [],
      recommendations: [],
    });
    vi.spyOn(api, "fetchSettings").mockResolvedValue({
      cloud_provider: {
        cloud_provider: "Google Cloud Platform",
        gcp_project_id: "cloudguardchange-516413",
        connection_status: "untested",
        authentication_method: "ADC",
        inventory_mode: "real",
        backend_service: "CloudChangeGuard API",
        last_successful_inventory_scan: null,
        status_detail: "Untested",
      },
      security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      default_security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      is_modified_from_defaults: false,
      persistence_mode: "in_memory_runtime",
      persistence_note: "Resets on restart.",
      risk_analysis: {
        editable: false,
        risk_index_formula: "Formula",
        finding_severity_weights: {},
        attack_path_score_components: {},
        severity_definitions: {},
        unknown_terraform_handling: "Unknown",
        insufficient_evidence_handling: "Insufficient",
      },
      scan_operations: [],
      integrations: [],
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
    // Standard view masks personal emails and collapses raw JSON evidence behind toggle
    expect(screen.queryByText(/yuguhatwar@gmail\.com/i)).not.toBeInTheDocument();
    expect(screen.getByText(/user:y\*\*\*r@gmail\.com/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /View Technical Evidence/i }));
    expect(screen.getByLabelText("Technical Evidence")).toBeInTheDocument();

    // Admin View reveals original identity
    fireEvent.click(screen.getByRole("button", { name: /Standard View/i }));
    expect(screen.getAllByText(/user:yuguhatwar@gmail\.com/i).length).toBeGreaterThanOrEqual(1);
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

  it("renders Attack Paths page with SVG graph, score breakdown, empty, refresh, and error states", async () => {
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
    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-01T16:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });

    const apSpy = vi
      .spyOn(api, "fetchAttackPaths")
      .mockResolvedValueOnce({
        project_id: "cloudguardchange-516413",
        mode: "real",
        analysis_timestamp: "2026-12-01T18:05:00Z",
        resources_analyzed: 26,
        iam_policies_analyzed: 1,
        classification_counts: { CONFIRMED: 0, POTENTIAL: 1, INCOMPLETE: 0 },
        severity_counts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0 },
        permission_gaps: [],
        graph: {
          node_count: 3,
          edge_count: 2,
          nodes: [
            { id: "principal:user:yuguhatwar@gmail.com", label: "user:yuguhatwar@gmail.com", node_type: "PRINCIPAL", asset_type: null, metadata: {} },
            { id: "role:roles/owner", label: "roles/owner", node_type: "ROLE", asset_type: null, metadata: {} },
            { id: "resource://cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413", label: "CloudGuardChange", node_type: "RESOURCE", asset_type: "cloudresourcemanager.googleapis.com/Project", metadata: {} },
          ],
          edges: [
            { id: "e1", source: "principal:user:yuguhatwar@gmail.com", target: "role:roles/owner", relation: "ASSIGNED_ROLE", verified: true, evidence: {}, missing_evidence: [] },
            { id: "e2", source: "role:roles/owner", target: "resource://cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413", relation: "GRANTS_ACCESS_TO", verified: true, evidence: {}, missing_evidence: [] },
          ],
        },
        attack_paths: [
          {
            path_id: "CCG-AP-001",
            title: "Compromised Identity (user:yuguhatwar@gmail.com) to roles/owner Access",
            scenario_type: "COMPROMISED_IDENTITY_TO_PRIVILEGED_ROLE",
            classification: "POTENTIAL",
            severity: "HIGH",
            risk_score: 68,
            score_breakdown: { exposure: 10, privilege: 30, reachability: 8, impact: 20, total: 68 },
            entry_point: "user:yuguhatwar@gmail.com",
            target_resource: "//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413",
            affected_resources: ["user:yuguhatwar@gmail.com", "//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413"],
            node_sequence: [
              "principal:user:yuguhatwar@gmail.com",
              "role:roles/owner",
              "resource://cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413",
            ],
            steps: [
              {
                step_number: 1,
                source: "principal:user:yuguhatwar@gmail.com",
                target: "role:roles/owner",
                relation: "ASSIGNED_ROLE",
                verified: true,
                description: "Principal user:yuguhatwar@gmail.com is bound to roles/owner",
                evidence: { member: "user:yuguhatwar@gmail.com", role: "roles/owner" },
              },
            ],
            missing_evidence: [],
            explanation: "Classified as POTENTIAL because exploitation depends on identity compromise.",
            remediation: "Replace primitive role roles/owner with scoped predefined roles.",
          },
        ],
      })
      .mockResolvedValueOnce({
        project_id: "cloudguardchange-516413",
        mode: "real",
        analysis_timestamp: "2026-12-01T18:06:00Z",
        resources_analyzed: 26,
        iam_policies_analyzed: 1,
        classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
        severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        permission_gaps: [],
        graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
        attack_paths: [],
      })
      .mockRejectedValueOnce({
        response: {
          status: 503,
          data: {
            error: "gcp_authentication_error",
            detail: "ADC credentials expired.",
          },
        },
      });

    render(<App />);
    const apNav = await screen.findByRole("button", { name: /Attack Paths/i });
    fireEvent.click(apNav);

    expect(
      await screen.findByRole("img", { name: /Directed attack path exposure graph/i })
    ).toBeInTheDocument();
    expect(screen.getAllByText("CCG-AP-001").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("68 / 100").length).toBeGreaterThanOrEqual(1);
    expect(
      screen.getByText(/Classified as POTENTIAL because exploitation depends on identity compromise/i)
    ).toBeInTheDocument();

    // Refresh -> empty state
    fireEvent.click(screen.getByRole("button", { name: /Refresh Attack Paths/i }));
    await waitFor(() => expect(apSpy).toHaveBeenCalledTimes(2));
    expect(
      await screen.findByText(/No confirmed, potential, or incomplete attack paths detected/i)
    ).toBeInTheDocument();

    // Refresh -> error state (no mock fallback)
    fireEvent.click(screen.getByRole("button", { name: /Refresh Attack Paths/i }));
    await waitFor(() => expect(apSpy).toHaveBeenCalledTimes(3));
    expect(
      await screen.findByText(/Attack-Path Analysis Failed \(gcp_authentication_error\)/i)
    ).toBeInTheDocument();
    expect(screen.queryByText("MOCK MODE")).not.toBeInTheDocument();
  });

  it("renders Change Analysis page, submits plan JSON, shows BLOCK/ALLOW decisions and API error", async () => {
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
    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-01T16:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-01T16:50:00Z",
      resources_analyzed: 1,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    vi.spyOn(api, "fetchRecommendations").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      generated_at: "2026-12-01T16:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      summary: { total_recommendations: 0, open_count: 0, in_progress_count: 0, resolved_count: 0, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, info_count: 0 },
      status_tracking_note: "Session scan tracking.",
      permission_gaps: [],
      recommendations: [],
    });
    vi.spyOn(api, "fetchSettings").mockResolvedValue({
      cloud_provider: {
        cloud_provider: "Google Cloud Platform",
        gcp_project_id: "cloudguardchange-516413",
        connection_status: "untested",
        authentication_method: "ADC",
        inventory_mode: "real",
        backend_service: "CloudChangeGuard API",
        last_successful_inventory_scan: null,
        status_detail: "Untested",
      },
      security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      default_security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      is_modified_from_defaults: false,
      persistence_mode: "in_memory_runtime",
      persistence_note: "Resets on restart.",
      risk_analysis: {
        editable: false,
        risk_index_formula: "Formula",
        finding_severity_weights: {},
        attack_path_score_components: {},
        severity_definitions: {},
        unknown_terraform_handling: "Unknown",
        insufficient_evidence_handling: "Insufficient",
      },
      scan_operations: [],
      integrations: [],
    });

    const analyzeSpy = vi
      .spyOn(api, "analyzeTerraformPlan")
      .mockResolvedValueOnce({
        analysis_id: "an-1",
        project_id: "test-project",
        baseline_mode: "plan_only",
        baseline_source_label: "terraform_prior_state",
        analysis_timestamp: "2026-12-01T18:25:00Z",
        terraform_version: "1.9.5",
        format_version: "1.2",
        resource_changes: [
          {
            address: "google_compute_firewall.allow_ssh",
            resource_type: "google_compute_firewall",
            name: "allow_ssh",
            action: "ADDED",
            asset_type: "compute.googleapis.com/Firewall",
            resource_id: "//compute.googleapis.com/projects/test-project/global/firewalls/allow-ssh",
            before: null,
            after: { name: "allow-ssh" },
            unknown_fields: ["source_ranges"],
            sensitive_fields: ["after.private_key"],
          },
        ],
        before_finding_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        after_finding_counts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        finding_diff: {
          introduced: [
            {
              rule_id: "CCG-NET-001",
              title: "Public Ingress Firewall Exposes Sensitive or All Ports",
              category: "NETWORK",
              severity: "CRITICAL",
              status: "CONFIRMED",
              risk_classification: "DIRECT_EXPOSURE",
              affected_resource: "//compute.googleapis.com/projects/test-project/global/firewalls/allow-ssh",
              asset_type: "compute.googleapis.com/Firewall",
              evidence: {},
              explanation: "Allows 0.0.0.0/0 on port 22.",
              remediation: "Restrict source_ranges.",
            },
          ],
          resolved: [],
          persisting: [],
          new_insufficient_data: [],
        },
        before_path_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
        after_path_counts: { CONFIRMED: 1, POTENTIAL: 0, INCOMPLETE: 0 },
        attack_path_diff: {
          new_paths: [
            {
              path_id: "CCG-AP-001",
              title: "Public Ingress to Exposed VM bastion-1 to roles/editor",
              scenario_type: "PUBLIC_INGRESS_TO_VM_TO_IAM",
              classification: "CONFIRMED",
              severity: "CRITICAL",
              risk_score: 94,
              score_breakdown: { exposure: 30, privilege: 30, reachability: 14, impact: 20, total: 94 },
              entry_point: "exposure:internet",
              target_resource: "//cloudresourcemanager.googleapis.com/projects/test-project",
              affected_resources: [],
              node_sequence: [],
              steps: [],
              missing_evidence: [],
              explanation: "Verified path.",
              remediation: "Restrict firewall.",
            },
          ],
          worsened_paths: [],
          resolved_paths: [],
          unchanged_paths: [],
        },
        after_graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
        risk_comparison: {
          before_peak_path_score: null,
          after_peak_path_score: 94,
          before_risk_index: 0,
          after_risk_index: 72,
          risk_delta: 72,
          drivers: [],
        },
        policy_decision: {
          decision: "BLOCK",
          should_block: true,
          summary: "BLOCK: Plan violates critical deployment security policies and must not be deployed.",
          triggered_policies: [
            {
              policy_id: "CCG-POL-BLOCK-001",
              decision: "BLOCK",
              threshold: "policy_block_on_new_critical_finding = true",
              observed_value: "1 new CRITICAL finding(s)",
              reason: "Plan introduces confirmed CRITICAL security misconfiguration(s).",
              evidence: {},
            },
          ],
        },
        permission_gaps: [],
        warnings: [],
      })
      .mockRejectedValueOnce({
        response: {
          status: 503,
          data: {
            error: "gcp_authentication_error",
            detail: "ADC credentials missing.",
          },
        },
      });

    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Change Analysis/i }));

    expect(
      await screen.findByText(/Upload or paste a/i)
    ).toBeInTheDocument();

    const textarea = screen.getByLabelText(/Terraform plan JSON input/i);
    fireEvent.change(textarea, {
      target: { value: JSON.stringify({ resource_changes: [] }) },
    });
    fireEvent.click(screen.getByRole("button", { name: /Analyze Plan/i }));

    await waitFor(() => expect(analyzeSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Policy Decision: BLOCK/i)).toBeInTheDocument();
    expect(screen.getByText("+72")).toBeInTheDocument();
    expect(screen.getByText("google_compute_firewall.allow_ssh")).toBeInTheDocument();
    expect(screen.getByText(/1 Sensitive Redacted/i)).toBeInTheDocument();
    expect(screen.getByText(/1 Unknown/i)).toBeInTheDocument();
    expect(screen.getByText("CCG-POL-BLOCK-001")).toBeInTheDocument();

    // Error state on second submission (no mock fallback)
    fireEvent.click(screen.getByRole("button", { name: /Analyze Plan/i }));
    await waitFor(() => expect(analyzeSpy).toHaveBeenCalledTimes(2));
    expect(
      await screen.findByText(/Change Analysis Failed \(gcp_authentication_error\)/i)
    ).toBeInTheDocument();
  });

  it("renders Recommendations Centre with severity filters, search, Terraform copy, empty, and error states", async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true,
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
    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-01T16:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-01T16:50:00Z",
      resources_analyzed: 1,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });

    const recSpy = vi
      .spyOn(api, "fetchRecommendations")
      .mockResolvedValueOnce({
        project_id: "cloudguardchange-516413",
        mode: "real",
        generated_at: "2026-12-02T00:10:00Z",
        resources_scanned: 26,
        iam_policies_scanned: 1,
        summary: {
          total_recommendations: 2,
          open_count: 2,
          in_progress_count: 0,
          resolved_count: 0,
          critical_count: 1,
          high_count: 0,
          medium_count: 1,
          low_count: 0,
          info_count: 0,
        },
        status_tracking_note: "Findings are marked RESOLVED only when confirmed absent on re-scan.",
        permission_gaps: [],
        recommendations: [
          {
            recommendation_id: "REC-CCG-NET-001-1",
            finding_id: "CCG-NET-001",
            title: "Restrict Public Firewall Ingress to Approved CIDRs or IAP",
            severity: "CRITICAL",
            finding_status: "CONFIRMED",
            remediation_status: "OPEN",
            category: "NETWORK",
            affected_resource: "//compute.googleapis.com/projects/p/global/firewalls/open-ssh",
            resource_type: "compute.googleapis.com/Firewall",
            problem_explanation: "Ingress allows 0.0.0.0/0 on port 22.",
            why_it_matters: "Exposes SSH directly to the internet.",
            recommended_remediation: "Restrict source_ranges to approved admin CIDRs or IAP.",
            expected_improvement: "Removes public SSH reachability.",
            verification_instructions: ["Describe firewall rule read-only."],
            missing_information: [],
            terraform_example: {
              resource_type: "google_compute_firewall",
              hcl: 'resource "google_compute_firewall" "restricted_admin_ingress" {}',
              placeholders: ["<APPROVED_ADMIN_CIDR>"],
              review_notice: "Illustrative snippet only — review before use.",
            },
            evidence: {},
            verified_resolved_at: null,
          },
          {
            recommendation_id: "REC-CCG-IAM-002-1",
            finding_id: "CCG-IAM-002",
            title: "Replace Broad Primitive IAM Role with Least-Privilege Predefined Roles",
            severity: "MEDIUM",
            finding_status: "CONFIRMED",
            remediation_status: "OPEN",
            category: "IAM",
            affected_resource: "//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413",
            resource_type: "cloudresourcemanager.googleapis.com/Project",
            problem_explanation: "Primitive role roles/owner assigned.",
            why_it_matters: "Broad project-wide blast radius.",
            recommended_remediation: "Replace roles/owner with scoped predefined roles.",
            expected_improvement: "Enforces least privilege.",
            verification_instructions: ["Inspect IAM policy."],
            missing_information: [],
            terraform_example: null,
            evidence: {},
            verified_resolved_at: null,
          },
        ],
      })
      .mockResolvedValueOnce({
        project_id: "cloudguardchange-516413",
        mode: "real",
        generated_at: "2026-12-02T00:11:00Z",
        resources_scanned: 26,
        iam_policies_scanned: 1,
        summary: {
          total_recommendations: 0,
          open_count: 0,
          in_progress_count: 0,
          resolved_count: 0,
          critical_count: 0,
          high_count: 0,
          medium_count: 0,
          low_count: 0,
          info_count: 0,
        },
        status_tracking_note: "Findings are marked RESOLVED only when confirmed absent on re-scan.",
        permission_gaps: [],
        recommendations: [],
      })
      .mockRejectedValueOnce({
        response: {
          status: 503,
          data: {
            error: "gcp_authentication_error",
            detail: "ADC credentials expired.",
          },
        },
      });

    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Recommendations/i }));

    expect(
      await screen.findByText("Restrict Public Firewall Ingress to Approved CIDRs or IAP")
    ).toBeInTheDocument();
    expect(
      screen.getByText("Replace Broad Primitive IAM Role with Least-Privilege Predefined Roles")
    ).toBeInTheDocument();

    // Test Terraform snippet copy
    fireEvent.click(screen.getByRole("button", { name: /Copy Example/i }));
    await waitFor(() =>
      expect(writeTextMock).toHaveBeenCalledWith(
        'resource "google_compute_firewall" "restricted_admin_ingress" {}'
      )
    );

    // Test Mark Under Review triage state
    const reviewBtns = screen.getAllByRole("button", { name: /Mark Under Review/i });
    fireEvent.click(reviewBtns[0]);
    expect(screen.getAllByText("UNDER REVIEW").length).toBeGreaterThanOrEqual(1);
    fireEvent.click(screen.getByRole("button", { name: /Mark Open/i }));

    // Test severity filter
    fireEvent.click(screen.getByRole("button", { name: "Critical" }));
    expect(
      screen.getByText("Restrict Public Firewall Ingress to Approved CIDRs or IAP")
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Replace Broad Primitive IAM Role with Least-Privilege Predefined Roles")
    ).not.toBeInTheDocument();

    // Reset severity and test search
    fireEvent.click(screen.getAllByRole("button", { name: "ALL" })[0]);
    const searchInput = screen.getByPlaceholderText(
      /Search finding ID, resource, or title/i
    );
    fireEvent.change(searchInput, { target: { value: "CCG-IAM-002" } });
    expect(
      screen.getByText("Replace Broad Primitive IAM Role with Least-Privilege Predefined Roles")
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Restrict Public Firewall Ingress to Approved CIDRs or IAP")
    ).not.toBeInTheDocument();

    // Refresh -> empty state
    fireEvent.change(searchInput, { target: { value: "" } });
    fireEvent.click(
      screen.getByRole("button", { name: /Refresh Recommendations/i })
    );
    await waitFor(() => expect(recSpy).toHaveBeenCalledTimes(2));
    expect(
      await screen.findByText(/No open or resolved recommendations for project/i)
    ).toBeInTheDocument();

    // Refresh -> error state (no mock fallback)
    fireEvent.click(
      screen.getByRole("button", { name: /Refresh Recommendations/i })
    );
    await waitFor(() => expect(recSpy).toHaveBeenCalledTimes(3));
    expect(
      await screen.findByText(/Failed to Load Recommendations \(gcp_authentication_error\)/i)
    ).toBeInTheDocument();
    expect(screen.queryByText("MOCK MODE")).not.toBeInTheDocument();
  });

  it("renders Settings Configuration Centre with policy validation, save, reset confirmation, connection test, and error states", async () => {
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
    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-01T16:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-01T16:50:00Z",
      resources_analyzed: 1,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    vi.spyOn(api, "fetchRecommendations").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      generated_at: "2026-12-01T16:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      summary: { total_recommendations: 0, open_count: 0, in_progress_count: 0, resolved_count: 0, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, info_count: 0 },
      status_tracking_note: "Session scan tracking.",
      permission_gaps: [],
      recommendations: [],
    });

    const baseSettingsPayload = {
      cloud_provider: {
        cloud_provider: "Google Cloud Platform",
        gcp_project_id: "cloudguardchange-516413",
        connection_status: "untested",
        authentication_method: "Windows Application Default Credentials (ADC)",
        inventory_mode: "real",
        backend_service: "CloudChangeGuard API",
        last_successful_inventory_scan: null,
        status_detail: "Click Test Connection to verify live access.",
      },
      security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      default_security_policies: {
        policy_block_on_new_critical_finding: true,
        policy_block_on_risk_delta: 30,
        policy_block_on_confirmed_path_score: 80,
        policy_warn_on_noncritical_finding: true,
        policy_warn_on_incomplete_data: true,
        policy_warn_min_path_score: 40,
      },
      is_modified_from_defaults: false,
      persistence_mode: "in_memory_runtime",
      persistence_note: "Resets when the backend restarts.",
      risk_analysis: {
        editable: false,
        risk_index_formula: "Sum of finding weights + round(0.5 * path score)",
        finding_severity_weights: { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3, INFO: 0 },
        attack_path_score_components: { exposure: "0-30", total: "0-100" },
        severity_definitions: { CRITICAL: "80-100" },
        unknown_terraform_handling: "Omitted unknown fields trigger INCOMPLETE.",
        insufficient_evidence_handling: "Missing telemetry triggers INSUFFICIENT_DATA.",
      },
      scan_operations: [
        {
          operation_id: "gcp_inventory",
          name: "GCP Inventory Scan",
          endpoint: "/api/v1/inventory",
          method: "GET",
          availability: "available",
          supports_manual_refresh: true,
          last_successful_execution: null,
          current_status: "never_run",
          detail: null,
        },
      ],
      integrations: [
        {
          integration_id: "github_actions",
          name: "GitHub Actions",
          status: "workflow_defined_locally",
          ready: false,
          detail: "Workflow file exists locally; remote execution not verified.",
          evidence: { workflow_file_present: "yes", remote_run_verified: "no" },
        },
      ],
    };

    const settingsSpy = vi
      .spyOn(api, "fetchSettings")
      .mockResolvedValueOnce(baseSettingsPayload)
      .mockResolvedValueOnce({
        ...baseSettingsPayload,
        is_modified_from_defaults: true,
        security_policies: {
          ...baseSettingsPayload.security_policies,
          policy_block_on_risk_delta: 50,
        },
      })
      .mockResolvedValueOnce(baseSettingsPayload)
      .mockResolvedValueOnce({
        ...baseSettingsPayload,
        cloud_provider: {
          ...baseSettingsPayload.cloud_provider,
          connection_status: "connected",
        },
      })
      .mockRejectedValueOnce({
        response: {
          status: 500,
          data: { error: "internal_server_error", detail: "Settings backend offline." },
        },
      });

    const saveSpy = vi
      .spyOn(api, "updateSecurityPolicies")
      .mockRejectedValueOnce({
        response: { data: { detail: "Backend policy save error." } },
      })
      .mockResolvedValueOnce({
        message: "Security policy thresholds updated for subsequent API change analyses.",
      });

    const resetSpy = vi.spyOn(api, "resetSecurityPolicies").mockResolvedValue({
      message: "Security policy thresholds restored to configured defaults.",
    });

    const connSpy = vi.spyOn(api, "testCloudConnection").mockResolvedValue({
      connection_status: "connected",
      message: "Connected to GCP Cloud Asset Inventory (26 resources observed).",
    });

    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Settings/i }));

    expect(
      await screen.findByText("Settings & Security Policy Configuration")
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "1. Cloud Provider Configuration" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "2. Security Policy Configuration" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "3. Risk Analysis Configuration" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "4. Scan Configuration" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "5. Integrations" })).toBeInTheDocument();

    // Validation error when delta is out of bounds
    const deltaInput = screen.getByLabelText("Risk Delta Block Threshold");
    fireEvent.change(deltaInput, { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: /Save Changes/i }));
    expect(
      await screen.findByText(/Risk Delta block threshold must be an integer between 1 and 200/i)
    ).toBeInTheDocument();

    // Save failure state
    fireEvent.change(deltaInput, { target: { value: "50" } });
    fireEvent.click(screen.getByRole("button", { name: /Save Changes/i }));
    expect(
      await screen.findByText(/Backend policy save error/i)
    ).toBeInTheDocument();

    // Save success state
    fireEvent.click(screen.getByRole("button", { name: /Save Changes/i }));
    await waitFor(() => expect(saveSpy).toHaveBeenCalledTimes(2));
    expect(
      await screen.findByText(/Security policy thresholds updated/i)
    ).toBeInTheDocument();

    // Reset confirmation dialog
    fireEvent.click(screen.getByRole("button", { name: /Reset to Defaults/i }));
    expect(
      screen.getByRole("alertdialog", { name: /Confirm policy reset/i })
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Confirm Reset/i }));
    await waitFor(() => expect(resetSpy).toHaveBeenCalledTimes(1));
    expect(
      await screen.findByText(/Security policy thresholds restored to configured defaults/i)
    ).toBeInTheDocument();

    // Test connection
    fireEvent.click(screen.getByRole("button", { name: /Test Connection/i }));
    await waitFor(() => expect(connSpy).toHaveBeenCalledTimes(1));
    const connMatches = await screen.findAllByText(
      /Connected to GCP Cloud Asset Inventory \(26 resources observed\)/i
    );
    expect(connMatches.length).toBeGreaterThanOrEqual(1);

    // Settings load error state
    fireEvent.click(screen.getByRole("button", { name: /Refresh Settings/i }));
    await waitFor(() => expect(settingsSpy).toHaveBeenCalledTimes(5));
    expect(
      await screen.findByText(/Failed to Load Settings \(internal_server_error\)/i)
    ).toBeInTheDocument();
  });

  it("avoids simultaneous security API scans on startup and lazy-loads tabs with explicit refresh support", async () => {
    let resolvePendingInv;
    const pendingInv = new Promise((resolve) => {
      resolvePendingInv = resolve;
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
    const invSpy = vi.spyOn(api, "fetchInventory").mockReturnValueOnce(pendingInv);
    const secSpy = vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-01T16:50:00Z",
      collection_timestamp: "2026-12-01T16:50:00Z",
      cache_status: "hit",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });
    const pathSpy = vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-01T16:50:00Z",
      collection_timestamp: "2026-12-01T16:50:00Z",
      cache_status: "hit",
      resources_analyzed: 1,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    const recSpy = vi.spyOn(api, "fetchRecommendations").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      generated_at: "2026-12-01T16:50:00Z",
      collection_timestamp: "2026-12-01T16:50:00Z",
      cache_status: "hit",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      summary: {
        total_recommendations: 0,
        critical_count: 0,
        high_count: 0,
        medium_count: 0,
        low_count: 0,
        open_count: 0,
        resolved_count: 0,
        manual_review_count: 0,
        insufficient_data_count: 0,
      },
      status_tracking_note: "Live scan verification",
      permission_gaps: [],
      recommendations: [],
    });
    const setSpy = vi.spyOn(api, "fetchSettings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      is_modified_from_defaults: false,
      security_policies: {},
      default_security_policies: {},
      cloud_provider: {},
      risk_analysis: {},
      scan_configuration: {},
      integrations: {},
    });

    render(<App />);

    // While initial inventory request is pending, no parallel security/settings calls fire
    await waitFor(() => expect(invSpy).toHaveBeenCalledTimes(1));
    expect(secSpy).not.toHaveBeenCalled();
    expect(pathSpy).not.toHaveBeenCalled();
    expect(recSpy).not.toHaveBeenCalled();
    expect(setSpy).not.toHaveBeenCalled();

    // Resolving inventory triggers sequential posture hydration; Recommendations & Settings stay lazy
    resolvePendingInv({
      project_id: "cloudguardchange-516413",
      mode: "real",
      collection_timestamp: "2026-12-01T16:50:00Z",
      cache_status: "miss",
      total_resource_count: 1,
      resource_types: ["storage.googleapis.com/Bucket"],
      resource_names: ["//storage.googleapis.com/demo-bucket"],
      locations: ["us-central1"],
      resources: [],
    });
    await waitFor(() => expect(secSpy).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(pathSpy).toHaveBeenCalledTimes(1));
    expect(recSpy).not.toHaveBeenCalled();
    expect(setSpy).not.toHaveBeenCalled();

    // Switching to Security Findings uses already-loaded cache and Refresh Scan bypasses cache
    fireEvent.click(await screen.findByRole("button", { name: /Security Findings/i }));
    expect(secSpy).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: /^Refresh Scan$/i }));
    await waitFor(() => expect(secSpy).toHaveBeenCalledTimes(2));
    expect(secSpy).toHaveBeenLastCalledWith(true);
  });

  it("lazy-loads persisted scan and change history on Cloud Resources with diff inspection", async () => {
    vi.spyOn(api, "fetchHealthStatus").mockResolvedValue({
      status: "healthy",
      service: "CloudChangeGuard API",
    });
    vi.spyOn(api, "fetchSystemInfo").mockResolvedValue({
      project_name: "CloudChangeGuard",
      backend_technology: "Python 3.11.9 / FastAPI",
      project_phase: "Phase 2",
      available_modules: [],
    });
    vi.spyOn(api, "fetchInventory").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      collection_timestamp: "2026-12-02T12:50:00Z",
      cache_status: "miss",
      total_resource_count: 1,
      resource_types: ["storage.googleapis.com/Bucket"],
      resource_names: ["//storage.googleapis.com/demo-bucket"],
      locations: ["us-central1"],
      resources: [
        {
          name: "//storage.googleapis.com/demo-bucket",
          display_name: "demo-bucket",
          asset_type: "storage.googleapis.com/Bucket",
          location: "us-central1",
          state: null,
          project: "projects/123456",
        },
      ],
    });
    const scanHistSpy = vi.spyOn(api, "fetchScanHistory").mockResolvedValue({
      total: 1,
      limit: 10,
      offset: 0,
      items: [
        {
          id: "scan-1",
          project_id: "cloudguardchange-516413",
          scan_type: "security_snapshot",
          scan_mode: "real",
          status: "succeeded",
          resource_count: 26,
          started_at: "2026-12-02T12:50:00Z",
          completed_at: "2026-12-02T12:50:03Z",
          error_message: null,
          change_event_count: 1,
          snapshot_count: 26,
        },
      ],
    });
    const changeHistSpy = vi.spyOn(api, "fetchChangeHistory").mockResolvedValue({
      total: 1,
      limit: 20,
      offset: 0,
      items: [
        {
          id: "ev-1",
          project_id: "cloudguardchange-516413",
          resource_id: "res-1",
          resource_name: "//compute.googleapis.com/projects/cloudguardchange-516413/global/firewalls/allow-ssh",
          display_name: "allow-ssh",
          asset_type: "compute.googleapis.com/Firewall",
          scan_run_id: "scan-1",
          action: "MODIFIED",
          classification: "RISKY",
          risk_delta: 25,
          actor_email: null,
          event_timestamp: "2026-12-02T12:50:02Z",
          diff_summary: {
            classification_reasons: ["Introduced CRITICAL finding CCG-NET-001: Public Ingress Firewall Exposes Sensitive or All Ports."],
          },
        },
      ],
    });
    const eventDetailSpy = vi.spyOn(api, "fetchChangeEventDetail").mockResolvedValue({
      id: "ev-1",
      project_id: "cloudguardchange-516413",
      resource_id: "res-1",
      resource_name: "//compute.googleapis.com/projects/cloudguardchange-516413/global/firewalls/allow-ssh",
      display_name: "allow-ssh",
      asset_type: "compute.googleapis.com/Firewall",
      scan_run_id: "scan-1",
      action: "MODIFIED",
      classification: "RISKY",
      risk_delta: 25,
      actor_email: null,
      event_timestamp: "2026-12-02T12:50:02Z",
      diff_summary: {},
      before_state: { attributes: { sourceRanges: ["10.0.0.0/8"] } },
      after_state: { attributes: { sourceRanges: ["0.0.0.0/0"] } },
    });

    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-02T12:50:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-02T12:50:00Z",
      resources_analyzed: 1,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    vi.spyOn(api, "fetchRecentRealtimeEvents").mockResolvedValue({
      consumer: { enabled: true, running: true, messages_processed: 0, duplicates_skipped: 0 },
      recent_change_events: [],
      recent_processed_messages: [],
    });

    render(<App />);

    expect(scanHistSpy).not.toHaveBeenCalled();
    expect(changeHistSpy).not.toHaveBeenCalled();

    const cloudButtons = await screen.findAllByRole("button", { name: /Cloud Resources/i });
    fireEvent.click(cloudButtons[0]);
    await waitFor(() => expect(scanHistSpy).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(changeHistSpy).toHaveBeenCalledWith({ limit: 20 }));

    expect(await screen.findByText(/Historical Snapshots & Cloud Change History/i)).toBeInTheDocument();
    expect(screen.getByText("security_snapshot")).toBeInTheDocument();
    expect(screen.getByText("allow-ssh")).toBeInTheDocument();
    expect(screen.getByText("+25")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^View Diff$/i }));
    await waitFor(() => expect(eventDetailSpy).toHaveBeenCalledWith("ev-1"));
    expect(await screen.findByText(/Snapshot Diff: allow-ssh \(MODIFIED\)/i)).toBeInTheDocument();
  });

  it("displays live Pub/Sub event stream with actor attribution in Cloud Resources and Change Analysis", async () => {
    vi.spyOn(api, "fetchHealthStatus").mockResolvedValue({
      status: "healthy",
      service: "CloudChangeGuard API",
    });
    vi.spyOn(api, "fetchSystemInfo").mockResolvedValue({
      project_name: "CloudChangeGuard",
      backend_technology: "Python 3.11.9 / FastAPI",
      project_phase: "Phase 3",
      available_modules: [],
    });
    vi.spyOn(api, "fetchInventory").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      collection_timestamp: "2026-12-02T13:20:00Z",
      cache_status: "miss",
      total_resource_count: 0,
      resource_types: [],
      resource_names: [],
      locations: [],
      resources: [],
    });
    vi.spyOn(api, "fetchScanHistory").mockResolvedValue({
      total: 0,
      limit: 10,
      offset: 0,
      items: [],
    });
    const livePayload = {
      consumer: {
        enabled: true,
        running: true,
        subscription: "projects/cloudguardchange-516413/subscriptions/ccg-asset-events-sub",
        max_messages: 10,
        messages_processed: 4,
        duplicates_skipped: 1,
      },
      recent_change_events: [
        {
          id: "live-ev-1",
          project_id: "cloudguardchange-516413",
          resource_id: "res-live-1",
          resource_name: "//storage.googleapis.com/ccg-live-bucket",
          display_name: "ccg-live-bucket",
          asset_type: "storage.googleapis.com/Bucket",
          scan_run_id: "scan-live-1",
          action: "MODIFIED",
          classification: "RISKY",
          risk_delta: 25,
          actor_email: "yuguhatwar@gmail.com",
          event_source: "ASSET_IAM_FEED",
          event_timestamp: "2026-12-02T13:21:00Z",
          diff_summary: {
            classification_reasons: ["Introduced CRITICAL finding CCG-IAM-001: Public IAM Principal Granted Access."],
          },
        },
      ],
      recent_processed_messages: [],
    };
    vi.spyOn(api, "fetchChangeHistory").mockResolvedValue({
      total: 1,
      limit: 20,
      offset: 0,
      items: livePayload.recent_change_events,
    });
    const liveSpy = vi.spyOn(api, "fetchRecentRealtimeEvents").mockResolvedValue(livePayload);

    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Change Analysis/i }));

    await waitFor(() => expect(liveSpy).toHaveBeenCalled());
    expect(await screen.findByText(/Live Cloud Change Event Stream/i)).toBeInTheDocument();
    expect(screen.getByText(/Security Warning: RISKY GCP Configuration Change Detected/i)).toBeInTheDocument();
    expect(screen.getByText("ASSET_IAM_FEED")).toBeInTheDocument();
    expect(screen.getByText("ccg-live-bucket")).toBeInTheDocument();
    // Standard View masks personal email
    expect(screen.getByText("y***r@gmail.com")).toBeInTheDocument();
    expect(screen.queryByText("yuguhatwar@gmail.com")).not.toBeInTheDocument();
    expect(screen.getByText("RISKY")).toBeInTheDocument();

    // Toggling Admin View reveals original actor email
    fireEvent.click(screen.getByRole("button", { name: /Standard View/i }));
    expect(screen.getByText("yuguhatwar@gmail.com")).toBeInTheDocument();

    const cloudNavs = await screen.findAllByRole("button", { name: /Cloud Resources/i });
    fireEvent.click(cloudNavs[0]);
    expect(await screen.findByText(/Real-Time Monitor:/i)).toBeInTheDocument();
    expect(screen.getByText("yuguhatwar@gmail.com")).toBeInTheDocument();
  });

  it("hides internal endpoints and routes from normal operator views and gates Admin Diagnostics", async () => {
    vi.spyOn(api, "fetchHealthStatus").mockResolvedValue({
      status: "healthy",
      service: "CloudChangeGuard API",
      database: { status: "connected", detail: "Connected" },
    });
    vi.spyOn(api, "fetchSystemInfo").mockResolvedValue({
      project_name: "CloudChangeGuard",
      backend_technology: "Python 3.11.9 / FastAPI",
      project_phase: "Phase 3",
      available_modules: [
        { name: "Cloud Asset Discovery", phase: "Phase 1", status: "active", description: "Discovers assets" },
      ],
    });
    vi.spyOn(api, "fetchInventory").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      collection_timestamp: "2026-12-02T13:20:00Z",
      total_resource_count: 1,
      resource_types: ["storage.googleapis.com/Bucket"],
      resource_names: ["//storage.googleapis.com/demo-bucket"],
      locations: ["us-central1"],
      resources: [],
    });
    vi.spyOn(api, "fetchSecurityFindings").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      scan_timestamp: "2026-12-02T13:20:00Z",
      resources_scanned: 1,
      iam_policies_scanned: 1,
      confirmed_finding_count: 0,
      insufficient_data_count: 0,
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      findings: [],
    });
    vi.spyOn(api, "fetchAttackPaths").mockResolvedValue({
      project_id: "cloudguardchange-516413",
      mode: "real",
      analysis_timestamp: "2026-12-02T13:20:00Z",
      resources_analyzed: 1,
      iam_policies_analyzed: 1,
      classification_counts: { CONFIRMED: 0, POTENTIAL: 0, INCOMPLETE: 0 },
      severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      permission_gaps: [],
      graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
      attack_paths: [],
    });
    vi.spyOn(api, "fetchRecentRealtimeEvents").mockResolvedValue({
      consumer: { enabled: false, running: false, subscription: "projects/p/subscriptions/s", messages_processed: 0, duplicates_skipped: 0 },
      recent_change_events: [],
      recent_processed_messages: [],
    });
    vi.spyOn(api, "fetchChangeHistory").mockResolvedValue({ total: 0, limit: 5, offset: 0, items: [] });

    render(<App />);

    expect(await screen.findByText("CloudChangeGuard Services: Connected")).toBeInTheDocument();
    expect(screen.queryByText(/http:\/\/127\.0\.0\.1:8000/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/\/api\/v1\//i)).not.toBeInTheDocument();

    // Admin Diagnostics requires Administrator View
    fireEvent.click(screen.getByRole("button", { name: /Admin Diagnostics/i }));
    expect(await screen.findByText(/Administrator Access Required/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Switch to Administrator View/i }));
    expect(await screen.findByText("Internal API Endpoint Catalog")).toBeInTheDocument();
    expect(screen.getByText("/api/v1/inventory")).toBeInTheDocument();
  });
});
