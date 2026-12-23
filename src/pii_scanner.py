"""
DPDP Rules 2025 PII Scanner (Rule 6(1)(a) / Section 8(5) Safeguards).

Detects unmasked personal data patterns (Email, Indian Phone, PAN, and
Aadhaar-like 12-digit identifiers) across text-based files and masks
findings before output.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Pattern, Tuple

# Ordered from most specific / longest numeric format to general
PII_PATTERNS: List[Tuple[str, Pattern[str], str]] = [
    (
        "aadhaar_like",
        re.compile(r"(?<!\d)[2-9]\d{3}(?:[\s-]\d{4}){2}(?!\d)|(?<!\d)[2-9]\d{11}(?!\d)"),
        "HIGH",
    ),
    (
        "pan",
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        "HIGH",
    ),
    (
        "indian_phone",
        re.compile(r"(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"),
        "MEDIUM",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "MEDIUM",
    ),
]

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

AI_LOG_KEYWORDS = ("ai", "chat", "prompt", "llm", "gpt", "model")


@dataclass
class PIIFinding:
    file: str
    line_number: int
    pii_type: str
    severity: str
    masked_value: str
    ai_exposure: bool
    dpdp_reference: str
    remediation: str


def mask_value(pii_type: str, raw_value: str) -> str:
    """Mask detected PII so audit outputs never store raw personal data."""
    if pii_type == "aadhaar_like":
        return "[REDACTED-GOV-ID]"

    if pii_type == "pan" and len(raw_value) == 10:
        return f"{raw_value[:2]}*****{raw_value[-3:]}"

    if pii_type == "email" and "@" in raw_value:
        local, domain = raw_value.split("@", 1)
        visible = local[0] if local else "*"
        return f"{visible}***@{domain}"

    if pii_type == "indian_phone":
        digits = re.sub(r"\D", "", raw_value)
        if len(digits) >= 4:
            return f"******{digits[-4:]}"
        return "[REDACTED-PHONE]"

    return "[REDACTED]"


def is_ai_log_file(file_path: Path) -> bool:
    """Flag files likely containing LLM/AI prompts or conversation logs."""
    name_lower = file_path.name.lower()
    return any(keyword in name_lower for keyword in AI_LOG_KEYWORDS)


def _overlaps(span: Tuple[int, int], occupied: List[Tuple[int, int]]) -> bool:
    start, end = span
    return any(not (end <= s or start >= e) for s, e in occupied)


def scan_file(file_path: Path, base_dir: Path | None = None) -> List[PIIFinding]:
    """Scan a single UTF-8 text file line-by-line for unmasked PII."""
    findings: List[PIIFinding] = []
    ai_flagged = is_ai_log_file(file_path)

    display_path = (
        str(file_path.relative_to(base_dir))
        if base_dir and file_path.is_relative_to(base_dir)
        else str(file_path)
    )

    try:
        with file_path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line_num, line in enumerate(handle, start=1):
                occupied_spans: List[Tuple[int, int]] = []

                for pii_type, pattern, base_severity in PII_PATTERNS:
                    for match in pattern.finditer(line):
                        span = match.span()
                        if _overlaps(span, occupied_spans):
                            continue

                        occupied_spans.append(span)
                        severity = "CRITICAL" if (ai_flagged and base_severity == "HIGH") else base_severity

                        findings.append(
                            PIIFinding(
                                file=display_path,
                                line_number=line_num,
                                pii_type=pii_type,
                                severity=severity,
                                masked_value=mask_value(pii_type, match.group(0)),
                                ai_exposure=ai_flagged,
                                dpdp_reference="DPDP Act s.8(5) / Rules 2025 Rule 6(1)(a)",
                                remediation=(
                                    "Strip or tokenize PII before LLM ingestion/logging."
                                    if ai_flagged
                                    else "Apply encryption, obfuscation, or masking at rest."
                                ),
                            )
                        )
    except OSError as exc:
        print(f"[WARN] Could not read {display_path}: {exc}", file=sys.stderr)

    return findings


def scan_path(target: str | Path) -> Dict[str, object]:
    """Scan a file or directory recursively and return structured findings."""
    target_path = Path(target).resolve()
    if not target_path.exists():
        raise FileNotFoundError(f"Target path not found: {target_path}")

    files_to_scan: List[Path] = []
    if target_path.is_file():
        files_to_scan.append(target_path)
        base_dir = target_path.parent
    else:
        base_dir = target_path
        for path in sorted(target_path.rglob("*")):
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS:
                files_to_scan.append(path)

    all_findings: List[PIIFinding] = []
    for file_path in files_to_scan:
        all_findings.extend(scan_file(file_path, base_dir=base_dir))

    summary_by_type: Dict[str, int] = {}
    for item in all_findings:
        summary_by_type[item.pii_type] = summary_by_type.get(item.pii_type, 0) + 1

    return {
        "target": str(target),
        "files_scanned": len(files_to_scan),
        "total_findings": len(all_findings),
        "ai_exposure_findings": sum(1 for f in all_findings if f.ai_exposure),
        "counts_by_type": summary_by_type,
        "findings": [asdict(f) for f in all_findings],
    }


if __name__ == "__main__":
    scan_target = sys.argv[1] if len(sys.argv) > 1 else "sample_data"
    result = scan_path(scan_target)
    print(json.dumps(result, indent=2))
