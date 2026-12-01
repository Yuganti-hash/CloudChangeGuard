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
      await screen.findByRole("img", { name: /NetworkX attack path directed graph/i })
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
});
