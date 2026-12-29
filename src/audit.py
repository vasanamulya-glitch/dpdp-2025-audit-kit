"""
DPDP Rules 2025 & AI-Privacy CLI Audit Kit — Main Entry Point.

Runs both the PII Scanner (Rule 6(1)(a)) and Security Safeguards Checker
(Section 8(5) / Rule 6(1)(b)-(c)), then writes JSON and Markdown reports.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

# Allow running via `python3 src/audit.py` OR `python3 -m src.audit`
try:
    from pii_scanner import scan_path
    from safeguards import run_safeguard_checks
except ImportError:
    from src.pii_scanner import scan_path
    from src.safeguards import run_safeguard_checks


SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def count_severities(
    pii_findings: List[Dict[str, Any]],
    safeguard_findings: List[Dict[str, Any]],
) -> Dict[str, int]:
    """Tally findings across both scanners by severity level."""
    counts = {level: 0 for level in SEVERITY_ORDER}
    for item in pii_findings + safeguard_findings:
        sev = str(item.get("severity", "LOW")).upper()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def determine_risk_rating(severity_counts: Dict[str, int]) -> str:
    """Assign an overall audit risk rating based on highest severity found."""
    if severity_counts.get("CRITICAL", 0) > 0:
        return "CRITICAL"
    if severity_counts.get("HIGH", 0) > 0:
        return "HIGH"
    if severity_counts.get("MEDIUM", 0) > 0:
        return "MODERATE"
    return "LOW"


def _escape_md(value: Any) -> str:
    """Keep Markdown table cells clean if a value contains pipes or newlines."""
    if value is None:
        return "-"
    return str(value).replace("|", "\\|").replace("\n", " ")


def build_markdown_report(report: Dict[str, Any]) -> str:
    """Render the combined audit dictionary as a readable Markdown report."""
    meta = report["metadata"]
    summary = report["summary"]
    sev = summary["severity_counts"]
    pii_data = report["pii_scan"]
    safeguard_data = report["safeguard_checks"]

    lines: List[str] = [
        "# DPDP Rules 2025 & AI-Privacy Audit Report",
        "",
        f"- **Generated (UTC):** `{meta['generated_at_utc']}`",
        f"- **Target Scanned:** `{meta['target']}`",
        f"- **Overall Risk Rating:** **{summary['overall_risk_rating']}**",
        f"- **Files Audited:** {summary['files_scanned']}",
        f"- **Total Findings:** {summary['total_findings']} "
        f"(PII: {summary['pii_findings_count']}, Safeguards: {summary['safeguard_findings_count']})",
        f"- **AI/LLM Log PII Exposures:** {summary['ai_exposure_findings']}",
        "",
        "---",
        "",
        "## 1. Executive Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
    ]

    for level in SEVERITY_ORDER:
        lines.append(f"| **{level}** | {sev.get(level, 0)} |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. Unmasked PII Findings (DPDP Act s.8(5) / Rule 6(1)(a))",
            "",
        ]
    )

    if pii_data["findings"]:
        lines.extend(
            [
                "| File | Line | PII Type | Severity | Masked Sample | AI Log | Remediation |",
                "| :--- | :---: | :--- | :---: | :--- | :---: | :--- |",
            ]
        )
        for f in pii_data["findings"]:
            ai_flag = "Yes" if f["ai_exposure"] else "No"
            lines.append(
                f"| `{_escape_md(f['file'])}` "
                f"| {_escape_md(f['line_number'])} "
                f"| `{_escape_md(f['pii_type'])}` "
                f"| **{f['severity']}** "
                f"| `{_escape_md(f['masked_value'])}` "
                f"| {ai_flag} "
                f"| {_escape_md(f['remediation'])} |"
            )
    else:
        lines.append("No unmasked PII patterns detected.")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. Security Safeguard Findings (DPDP Act s.8(5) / Rule 6(1)(b)-(c))",
            "",
        ]
    )

    if safeguard_data["findings"]:
        lines.extend(
            [
                "| File | Line | Check Type | Severity | Detail | Reference | Remediation |",
                "| :--- | :---: | :--- | :---: | :--- | :--- | :--- |",
            ]
        )
        for f in safeguard_data["findings"]:
            lines.append(
                f"| `{_escape_md(f['file'])}` "
                f"| {_escape_md(f['line_number'])} "
                f"| `{_escape_md(f['check_type'])}` "
                f"| **{f['severity']}** "
                f"| {_escape_md(f['detail'])} "
                f"| {_escape_md(f['dpdp_reference'])} "
                f"| {_escape_md(f['remediation'])} |"
            )
    else:
        lines.append("No security safeguard gaps detected.")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Prioritized Remediation Checklist",
            "",
            "1. **Critical / AI-Log Exposure:** Strip, redact, or tokenize personal data before sending prompts to LLMs or writing AI chat logs.",
            "2. **Secrets Management:** Rotate any exposed API keys/credentials immediately and move them into environment variables or a secrets manager.",
            "3. **Access Control (Rule 6(1)(b)):** Restrict permissions on files storing personal data (`chmod 600 <file>`).",
            "4. **Audit Logging (Rule 6(1)(c)):** Ensure every log line records a UTC ISO-8601 timestamp and retain access logs for at least 1 year.",
            "5. **Breach Readiness (Rule 7):** If real personal data is ever exposed, trigger your 72-hour CERT-In / Data Protection Board breach triage workflow.",
            "",
        ]
    )

    return "\n".join(lines)


def run_audit(target: str, out_dir: str, prefix: str) -> Dict[str, Path]:
    """Execute both scanners and write JSON + Markdown reports to out_dir."""
    pii_results = scan_path(target)
    safeguard_results = run_safeguard_checks(target)

    pii_findings = pii_results["findings"]
    safeguard_findings = safeguard_results["findings"]
    severity_counts = count_severities(pii_findings, safeguard_findings)

    report: Dict[str, Any] = {
        "metadata": {
            "tool": "dpdp-2025-audit-kit",
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target": target,
        },
        "summary": {
            "overall_risk_rating": determine_risk_rating(severity_counts),
            "files_scanned": pii_results["files_scanned"],
            "total_findings": len(pii_findings) + len(safeguard_findings),
            "pii_findings_count": len(pii_findings),
            "safeguard_findings_count": len(safeguard_findings),
            "ai_exposure_findings": pii_results["ai_exposure_findings"],
            "severity_counts": severity_counts,
        },
        "pii_scan": pii_results,
        "safeguard_checks": safeguard_results,
    }

    output_path = Path(out_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    json_file = output_path / f"{prefix}.json"
    md_file = output_path / f"{prefix}.md"

    json_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_file.write_text(build_markdown_report(report), encoding="utf-8")

    # Print a concise terminal summary
    s = report["summary"]
    print("=== DPDP 2025 Audit Complete ===")
    print(f"Target:        {target}")
    print(f"Files Scanned: {s['files_scanned']}")
    print(f"Overall Risk:  {s['overall_risk_rating']}")
    print(
        f"Findings:      {s['total_findings']} total "
        f"(CRITICAL: {severity_counts['CRITICAL']}, "
        f"HIGH: {severity_counts['HIGH']}, "
        f"MEDIUM: {severity_counts['MEDIUM']})"
    )
    print(f"AI Exposures:  {s['ai_exposure_findings']}")
    print(f"JSON Report:   {json_file}")
    print(f"MD Report:     {md_file}")

    return {"json": json_file, "markdown": md_file}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run India DPDP Rules 2025 PII & security safeguard audit."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="sample_data",
        help="File or directory to audit (default: sample_data)",
    )
    parser.add_argument(
        "--out-dir",
        default="reports",
        help="Directory to write JSON and Markdown reports (default: reports)",
    )
    parser.add_argument(
        "--prefix",
        default="dpdp_audit_report",
        help="Filename prefix for generated reports (default: dpdp_audit_report)",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    try:
        run_audit(args.target, args.out_dir, args.prefix)
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
