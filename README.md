# DPDP Rules 2025 & AI-Privacy CLI Audit Kit

A lightweight, zero-dependency Python CLI tool that audits local datasets, application logs, and AI/LLM chat logs against key technical obligations under **India's Digital Personal Data Protection (DPDP) Act, 2023** and the **DPDP Rules, 2025**.

Built to demonstrate practical **Privacy Engineering**, **AI Governance**, and **GRC-to-Code** automation using synthetic test data.

---

## Key Capabilities

1. **Unmasked Indian PII Detection (`src/pii_scanner.py`)**
   - Scans `.csv`, `.json`, `.log`, `.txt`, `.env`, `.yaml`, and `.yml` files for unmasked emails, Indian phone numbers, PAN formats, and 12-digit national ID patterns.
   - Automatically **masks every finding** before output so audit reports never leak raw personal data.
   - Detects **AI/LLM log exposure** (files matching `ai`, `chat`, `prompt`, `llm`, `gpt`, `model`) and escalates high-risk exposures to `CRITICAL`.
   - Mapped to **DPDP Act Section 8(5)** & **DPDP Rules 2025, Rule 6(1)(a)**.

2. **Reasonable Security Safeguards Checker (`src/safeguards.py`)**
   - **Hardcoded secrets:** Flags exposed API keys, private key headers, and plain-text credentials (masked in output).
   - **Audit log hygiene:** Flags log entries missing date/timestamps (**Rule 6(1)(c)**).
   - **POSIX file permissions:** Flags world-readable (`644`) or world-writable files with exact `chmod 600` remediation commands (**Rule 6(1)(b)**).

3. **Unified Audit Reporting (`src/audit.py`)**
   - Runs both engines in one command, computes an overall risk rating, and exports both **JSON** (`dpdp_audit_report.json`) and recruiter-readable **Markdown** (`dpdp_audit_report.md`) reports.

4. **Compliance Playbooks (`docs/`)**
   - [Consent Notice & Consent Manager Checklist](docs/consent_notice_checklist.md) (**Rule 3 & Rule 4**)
   - [72-Hour Personal Data Breach Triage Runbook](docs/breach_triage_72hr_checklist.md) (**Rule 7 & CERT-In 6-hr check**)

---

## Project Structure

```text
dpdp-2025-audit-kit/
├── src/
│   ├── pii_scanner.py        # Indian PII detection, masking & AI-log flagging
│   ├── safeguards.py         # Secrets, log timestamps & file permission checks
│   └── audit.py              # CLI entry point + JSON/Markdown report generator
├── sample_data/              # Synthetic test files (no real personal data)
│   ├── users.csv
│   ├── app.log
│   ├── records.json
│   └── ai_chat_logs.txt
├── docs/
│   ├── consent_notice_checklist.md
│   └── breach_triage_72hr_checklist.md
└── reports/
    ├── dpdp_audit_report.json
    └── dpdp_audit_report.md
```

---

## Quickstart

Requires **Python 3.10+** (standard library only — no `pip install` needed).

```bash
# Clone the repository
git clone [https://github.com/vasanamulya-glitch/dpdp-2025-audit-kit.git](https://github.com/vasanamulya-glitch/dpdp-2025-audit-kit.git)
cd dpdp-2025-audit-kit

# Run the full DPDP audit on synthetic sample data
python3 src/audit.py sample_data

# Optional: run individual modules standalone
python3 src/pii_scanner.py sample_data
python3 src/safeguards.py sample_data
```

### Sample CLI Output

```text
=== DPDP 2025 Audit Complete ===
Target:        sample_data
Files Scanned: 4
Overall Risk:  CRITICAL
Findings:      32 total (CRITICAL: 2, HIGH: 11, MEDIUM: 19)
AI Exposures:  6
JSON Report:   reports/dpdp_audit_report.json
MD Report:     reports/dpdp_audit_report.md
```

View a full generated report here: [`reports/dpdp_audit_report.md`](reports/dpdp_audit_report.md)

---

## Disclaimer

All files inside `sample_data/` contain **100% synthetic dummy data** created strictly for testing and demonstration. This toolkit is an educational engineering prototype and does not constitute formal legal advice.

Zero-Upload Browser Checkup Tool (`web/index.html`)

A standalone, single-file browser utility for instant local scanning without uploading sensitive files to any server:

- Drag-and-drop or paste `.txt`, `.csv`, `.log`, `.json`, `.env`, `.yaml`, and `.yml` files.
- Detects and masks Indian PII (emails, phone numbers, PAN, Aadhaar-like IDs) and API keys (`Rule 6(1)(a)` & `Rule 6(1)(b)`).
- Flags missing log timestamps (`Rule 6(1)(c)`).
- One-click **Copy redacted**, **Download redacted**, and **Export JSON** report.

Open `web/index.html` directly in any browser—no server or build step required.