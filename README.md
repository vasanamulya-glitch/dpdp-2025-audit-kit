# India DPDP Rules 2025 & AI-Privacy Audit Kit

Automated technical audit toolkit designed to help Indian startups and engineering teams identify personal data exposure and technical safeguard gaps ahead of the **May 13, 2027** enforcement deadline under the **Digital Personal Data Protection (DPDP) Act, 2023 & DPDP Rules, 2025**.

## Planned Capabilities
- **Indian PII Discovery Engine (`src/pii_scanner.py`):** Scans CSV, JSON, application logs, and AI chatbot transcripts for emails, Indian mobile numbers, PAN, and Aadhaar-like identifiers.
- **Technical Safeguard Checks (`src/safeguards.py`):** Flags exposed secrets, missing audit-log timestamps, and overly permissive file permissions mapped to **Section 8(5) & Rule 6**.
- **Compliance & Incident Templates (`docs/`):** Developer checklists for **Rule 4** (Notice & Consent) and **Rule 7** (72-Hour Data Protection Board breach intimation).

> **Disclaimer:** All files in `sample_data/` are 100% synthetic dummy data created strictly for testing.
