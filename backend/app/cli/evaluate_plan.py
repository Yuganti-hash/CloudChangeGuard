"""CLI entrypoint to evaluate a Terraform JSON plan without applying changes.

Exits with status code 1 on BLOCK, and 0 on ALLOW or WARN.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from app.core.config import get_settings
from app.schemas.change_analysis import BaselineMode, ChangeAnalysisResponse
from app.services.change_analysis_service import analyze_terraform_plan


def format_markdown_summary(result: ChangeAnalysisResponse) -> str:
    """Build a concise, non-sensitive markdown report for CI job summaries."""
    rc = result.risk_comparison
    pd = result.policy_decision
    lines = [
        f"## CloudChangeGuard Security Gate: `{pd.decision.value}`",
        "",
        f"- **Project ID:** `{result.project_id}`",
        f"- **Baseline Source:** `{result.baseline_source_label}`",
        f"- **Resource Changes:** `{len(result.resource_changes)}`",
        f"- **Risk Index (Before -> After):** `{rc.before_risk_index}` -> `{rc.after_risk_index}` (Delta: `{rc.risk_delta:+d}`)",
        f"- **Peak Path Score (Before -> After):** `{rc.before_peak_path_score}` -> `{rc.after_peak_path_score}`",
        f"- **Introduced Findings:** `{len(result.finding_diff.introduced)}` | **Resolved:** `{len(result.finding_diff.resolved)}`",
        f"- **New Attack Paths:** `{len(result.attack_path_diff.new_paths)}` | **Worsened:** `{len(result.attack_path_diff.worsened_paths)}` | **Resolved:** `{len(result.attack_path_diff.resolved_paths)}`",
        "",
        f"**Decision Summary:** {pd.summary}",
    ]

    if pd.triggered_policies:
        lines.extend(["", "### Triggered Policies"])
        for tp in pd.triggered_policies:
            lines.append(
                f"- **{tp.policy_id} (`{tp.decision.value}`)**: {tp.reason} (Threshold: `{tp.threshold}`, Observed: `{tp.observed_value}`)"
            )

    if rc.drivers:
        lines.extend(["", "### Risk Drivers"])
        for drv in rc.drivers:
            lines.append(
                f"- `{drv.source_address}` (`{drv.action.value}`, `{drv.impact_delta:+d}`): {drv.reason}"
            )

    lines.extend(
        [
            "",
            "> **Human Approval Boundary:** CloudChangeGuard does not run `terraform apply`. "
            "Even when `ALLOW` or `WARN` is returned, deployment requires explicit human review.",
        ]
    )
    return "\n".join(lines) + "\n"


def run_cli(
    plan_path: Path,
    baseline_mode: str = "plan_only",
    summary_out: Optional[Path] = None,
) -> int:
    """Evaluate a Terraform plan JSON file and return CI exit code (1 on BLOCK, 0 otherwise)."""
    settings = get_settings()
    raw_bytes = plan_path.read_bytes()
    if len(raw_bytes) > settings.max_terraform_plan_bytes:
        print(
            f"ERROR: Plan file size ({len(raw_bytes)} bytes) exceeds limit ({settings.max_terraform_plan_bytes}).",
            file=sys.stderr,
        )
        return 2

    plan_dict = json.loads(raw_bytes.decode("utf-8"))
    result = analyze_terraform_plan(
        plan=plan_dict,
        settings=settings,
        baseline_mode=BaselineMode(baseline_mode),
        store_result=False,
    )
    summary_md = format_markdown_summary(result)
    print(summary_md)

    if summary_out is not None:
        summary_out.parent.mkdir(parents=True, exist_ok=True)
        with summary_out.open("a", encoding="utf-8") as handle:
            handle.write(summary_md)

    return 1 if result.policy_decision.should_block else 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate a Terraform 'show -json' plan with CloudChangeGuard."
    )
    parser.add_argument("--plan", required=True, type=Path, help="Path to plan.json")
    parser.add_argument(
        "--baseline-mode",
        choices=["gcp", "plan_only"],
        default="plan_only",
        help="Baseline mode: 'plan_only' (Terraform prior_state) or 'gcp' (live ADC)",
    )
    parser.add_argument(
        "--summary-out",
        type=Path,
        default=None,
        help="Optional path to append Markdown summary (e.g. $GITHUB_STEP_SUMMARY)",
    )
    args = parser.parse_args()
    sys.exit(
        run_cli(
            plan_path=args.plan,
            baseline_mode=args.baseline_mode,
            summary_out=args.summary_out,
        )
    )


if __name__ == "__main__":
    main()
