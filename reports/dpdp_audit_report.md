# DPDP Rules 2025 & AI-Privacy Audit Report

- **Generated (UTC):** `2026-12-29T06:43:46Z`
- **Target Scanned:** `sample_data`
- **Overall Risk Rating:** **CRITICAL**
- **Files Audited:** 4
- **Total Findings:** 32 (PII: 26, Safeguards: 6)
- **AI/LLM Log PII Exposures:** 6

---

## 1. Executive Severity Summary

| Severity | Count |
| :--- | :---: |
| **CRITICAL** | 2 |
| **HIGH** | 11 |
| **MEDIUM** | 19 |
| **LOW** | 0 |

---

## 2. Unmasked PII Findings (DPDP Act s.8(5) / Rule 6(1)(a))

| File | Line | PII Type | Severity | Masked Sample | AI Log | Remediation |
| :--- | :---: | :--- | :---: | :--- | :---: | :--- |
| `ai_chat_logs.txt` | 1 | `pan` | **CRITICAL** | `AB*****34F` | Yes | Strip or tokenize PII before LLM ingestion/logging. |
| `ai_chat_logs.txt` | 1 | `indian_phone` | **MEDIUM** | `******2345` | Yes | Strip or tokenize PII before LLM ingestion/logging. |
| `ai_chat_logs.txt` | 2 | `aadhaar_like` | **CRITICAL** | `[REDACTED-GOV-ID]` | Yes | Strip or tokenize PII before LLM ingestion/logging. |
| `ai_chat_logs.txt` | 2 | `email` | **MEDIUM** | `a***@example.in` | Yes | Strip or tokenize PII before LLM ingestion/logging. |
| `ai_chat_logs.txt` | 3 | `indian_phone` | **MEDIUM** | `******3210` | Yes | Strip or tokenize PII before LLM ingestion/logging. |
| `ai_chat_logs.txt` | 3 | `email` | **MEDIUM** | `d***@testmail.com` | Yes | Strip or tokenize PII before LLM ingestion/logging. |
| `app.log` | 1 | `email` | **MEDIUM** | `a***@example.in` | No | Apply encryption, obfuscation, or masking at rest. |
| `app.log` | 2 | `pan` | **HIGH** | `AB*****34F` | No | Apply encryption, obfuscation, or masking at rest. |
| `app.log` | 2 | `indian_phone` | **MEDIUM** | `******2345` | No | Apply encryption, obfuscation, or masking at rest. |
| `app.log` | 4 | `aadhaar_like` | **HIGH** | `[REDACTED-GOV-ID]` | No | Apply encryption, obfuscation, or masking at rest. |
| `records.json` | 7 | `email` | **MEDIUM** | `m***@sample.in` | No | Apply encryption, obfuscation, or masking at rest. |
| `records.json` | 8 | `indian_phone` | **MEDIUM** | `******7766` | No | Apply encryption, obfuscation, or masking at rest. |
| `records.json` | 9 | `pan` | **HIGH** | `FG*****21Z` | No | Apply encryption, obfuscation, or masking at rest. |
| `records.json` | 10 | `aadhaar_like` | **HIGH** | `[REDACTED-GOV-ID]` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 2 | `aadhaar_like` | **HIGH** | `[REDACTED-GOV-ID]` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 2 | `pan` | **HIGH** | `AB*****34F` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 2 | `indian_phone` | **MEDIUM** | `******2345` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 2 | `email` | **MEDIUM** | `a***@example.in` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 3 | `aadhaar_like` | **HIGH** | `[REDACTED-GOV-ID]` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 3 | `pan` | **HIGH** | `PQ*****78K` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 3 | `indian_phone` | **MEDIUM** | `******2233` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 3 | `email` | **MEDIUM** | `d***@testmail.com` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 4 | `aadhaar_like` | **HIGH** | `[REDACTED-GOV-ID]` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 4 | `pan` | **HIGH** | `LM*****12Q` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 4 | `indian_phone` | **MEDIUM** | `******6789` | No | Apply encryption, obfuscation, or masking at rest. |
| `users.csv` | 4 | `email` | **MEDIUM** | `r***@corp.co.in` | No | Apply encryption, obfuscation, or masking at rest. |

---

## 3. Security Safeguard Findings (DPDP Act s.8(5) / Rule 6(1)(b)-(c))

| File | Line | Check Type | Severity | Detail | Reference | Remediation |
| :--- | :---: | :--- | :---: | :--- | :--- | :--- |
| `ai_chat_logs.txt` | 3 | `hardcoded_secret` | **HIGH** | Detected api_secret_key (sk***56) | DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b) | Rotate the exposed credential and load it from environment variables or a secrets manager. |
| `ai_chat_logs.txt` | - | `weak_permissions` | **MEDIUM** | File is world-readable (mode 644). | DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b) | Limit read access to owner only: chmod 600 ai_chat_logs.txt |
| `app.log` | 3 | `missing_timestamps` | **MEDIUM** | 1 log line(s) missing date/timestamp (e.g., lines 3). | DPDP Act s.8(5) / Rules 2025 Rule 6(1)(c) | Enforce UTC ISO-8601 timestamps on all application and AI logs and retain for at least 1 year. |
| `app.log` | - | `weak_permissions` | **MEDIUM** | File is world-readable (mode 644). | DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b) | Limit read access to owner only: chmod 600 app.log |
| `records.json` | - | `weak_permissions` | **MEDIUM** | File is world-readable (mode 644). | DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b) | Limit read access to owner only: chmod 600 records.json |
| `users.csv` | - | `weak_permissions` | **MEDIUM** | File is world-readable (mode 644). | DPDP Act s.8(5) / Rules 2025 Rule 6(1)(b) | Limit read access to owner only: chmod 600 users.csv |

---

## 4. Prioritized Remediation Checklist

1. **Critical / AI-Log Exposure:** Strip, redact, or tokenize personal data before sending prompts to LLMs or writing AI chat logs.
2. **Secrets Management:** Rotate any exposed API keys/credentials immediately and move them into environment variables or a secrets manager.
3. **Access Control (Rule 6(1)(b)):** Restrict permissions on files storing personal data (`chmod 600 <file>`).
4. **Audit Logging (Rule 6(1)(c)):** Ensure every log line records a UTC ISO-8601 timestamp and retain access logs for at least 1 year.
5. **Breach Readiness (Rule 7):** If real personal data is ever exposed, trigger your 72-hour CERT-In / Data Protection Board breach triage workflow.
