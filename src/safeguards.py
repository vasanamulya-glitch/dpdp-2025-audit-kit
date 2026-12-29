"""
DPDP Rules 2025 Reasonable Security Safeguards Checker
(DPDP Act s.8(5) / DPDP Rules 2025 Rule 6).

Checks files for:
1. Hardcoded secrets, API keys, and passwords (Rule 6(1)(a)-(b))
2. Log entries missing audit timestamps (Rule 6(1)(c))
3. Overly permissive POSIX file permissions (Rule 6(1)(b))
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Pattern, Tuple

SECRET_PATTERNS: List[Tuple[str, Pattern[str], str]] = [
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "CRITICAL",
    ),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "CRITICAL",
    ),
    (
        "api_secret_key",
        re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b|\bsk-[A-Za-z0-9_-]{16,}\b"),
        "HIGH",
    ),
    (
        "hardcoded_credential",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|pwd)\b"
            r"\s*[:=]\s*[\"']?([^\s\"',;}{]{4,})[\"']?"
        ),
        "HIGH",
    ),
]

# Matches common log date/timestamp formats (ISO-8601, YYYY/MM/DD, DD/Mon/YYYY, Syslog)
TIMESTAMP_PATTERN = re.compile(
    r"(?:\d{4}[-/]\d{2}[-/]\d{2}"
    r"|\d{2}[-/]\d{2}[-/]\d{4}"
    r"|\d{2}/[A-Za-z]{3}/\d{4}"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

SUPPORTED_EXTENSIONS = {
    ".csv",
    ".json",
    ".log",
    ".txt",
    ".env",
    ".yaml",
    ".yml",
}

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "reports",
}


@dataclass
class SafeguardFinding:
    file: str
    line_number: int | None
    check_type: str
    severity: str
    detail: str
    dpdp_reference: str
    remediation: str


def _mask_secret(raw_value: str) -> str:
    """Hide secret values so audit reports never leak credentials."""
    if len(raw_value) <= 4:
        return "****"
    return f"{raw_value[:2]}***{raw_value[-2:]}"


def check_secrets(file_path: Path, display_path: str) -> List[SafeguardFinding]:
    """Scan a text file line-by-line for hardcoded secrets or credentials."""
    findings: List[SafeguardFinding] = []
    try:
        with file_path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line_num, line in enumerate(handle, start=1):
                for secret_name, pattern, severity in SECRET_PATTERNS:
                    match = pattern.search(line)
                    if not match:
                        continue

                    raw_secret = match.group(1) if match.lastindex else match.group(0)
                    findings.append(
                        SafeguardFinding(
                            file=display_path,
                            line_number=line_num,
                            check_type="hardcoded_secret",
                            severity=severity,
                            detail=f"Detected {secret_name} ({_mask_secret(raw_secret)})",
                            dpdp_reference="DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b)",
                            remediation="Rotate the exposed credential and load it from environment variables or a secrets manager.",
                        )
                    )
                    break  # Avoid duplicate hits on the same line
    except OSError as exc:
        print(f"[WARN] Could not read {display_path}: {exc}", file=sys.stderr)

    return findings


def check_log_timestamps(file_path: Path, display_path: str) -> List[SafeguardFinding]:
    """Verify that log files contain timestamps on every non-empty entry."""
    is_log = file_path.suffix.lower() == ".log" or "log" in file_path.name.lower()
    if not is_log:
        return []

    missing_lines: List[int] = []
    try:
        with file_path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line_num, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                if not TIMESTAMP_PATTERN.search(line):
                    missing_lines.append(line_num)
    except OSError as exc:
        print(f"[WARN] Could not read {display_path}: {exc}", file=sys.stderr)
        return []

    if not missing_lines:
        return []

    sample_lines = ", ".join(str(n) for n in missing_lines[:5])
    suffix = "..." if len(missing_lines) > 5 else ""

    return [
        SafeguardFinding(
            file=display_path,
            line_number=missing_lines[0],
            check_type="missing_timestamps",
            severity="MEDIUM",
            detail=f"{len(missing_lines)} log line(s) missing date/timestamp (e.g., lines {sample_lines}{suffix}).",
            dpdp_reference="DPDP Act s.8(5) / Rules 2025 Rule 6(1)(c)",
            remediation="Enforce UTC ISO-8601 timestamps on all application and AI logs and retain for at least 1 year.",
        )
    ]


def check_file_permissions(file_path: Path, display_path: str) -> List[SafeguardFinding]:
    """Flag files that are world-writable or world-readable on POSIX systems."""
    findings: List[SafeguardFinding] = []
    try:
        mode = stat.S_IMODE(os.stat(file_path).st_mode)
    except OSError as exc:
        print(f"[WARN] Could not stat {display_path}: {exc}", file=sys.stderr)
        return findings

    octal_mode = oct(mode)[2:]

    if mode & stat.S_IWOTH:
        findings.append(
            SafeguardFinding(
                file=display_path,
                line_number=None,
                check_type="weak_permissions",
                severity="HIGH",
                detail=f"File is world-writable (mode {octal_mode}).",
                dpdp_reference="DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b)",
                remediation=f"Restrict permissions immediately: chmod 600 {display_path}",
            )
        )
    elif mode & stat.S_IROTH:
        findings.append(
            SafeguardFinding(
                file=display_path,
                line_number=None,
                check_type="weak_permissions",
                severity="MEDIUM",
                detail=f"File is world-readable (mode {octal_mode}).",
                dpdp_reference="DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b)",
                remediation=f"Limit read access to owner only: chmod 600 {display_path}",
            )
        )

    return findings


def run_safeguard_checks(target: str | Path) -> Dict[str, object]:
    """Run all Section 8(5) / Rule 6 safeguard checks on a file or directory."""
    target_path = Path(target).resolve()
    if not target_path.exists():
        raise FileNotFoundError(f"Target path not found: {target_path}")

    files_to_check: List[Path] = []
    if target_path.is_file():
        files_to_check.append(target_path)
        base_dir = target_path.parent
    else:
        base_dir = target_path
        for path in sorted(target_path.rglob("*")):
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS:
                files_to_check.append(path)

    all_findings: List[SafeguardFinding] = []
    for file_path in files_to_check:
        display_path = (
            str(file_path.relative_to(base_dir))
            if file_path.is_relative_to(base_dir)
            else str(file_path)
        )
        all_findings.extend(check_secrets(file_path, display_path))
        all_findings.extend(check_log_timestamps(file_path, display_path))
        all_findings.extend(check_file_permissions(file_path, display_path))

    counts_by_check: Dict[str, int] = {}
    for item in all_findings:
        counts_by_check[item.check_type] = counts_by_check.get(item.check_type, 0) + 1

    return {
        "target": str(target),
        "files_checked": len(files_to_check),
        "total_findings": len(all_findings),
        "counts_by_check": counts_by_check,
        "findings": [asdict(f) for f in all_findings],
    }


if __name__ == "__main__":
    scan_target = sys.argv[1] if len(sys.argv) > 1 else "sample_data"
    result = run_safeguard_checks(scan_target)
    print(json.dumps(result, indent=2))
