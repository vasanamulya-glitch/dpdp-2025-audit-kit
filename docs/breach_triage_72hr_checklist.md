# DPDP Rules 2025 — 72-Hour Personal Data Breach Triage Runbook

**Statutory Basis:** DPDP Act, 2023 (Section 8(6)) · DPDP Rules, 2025 (**Rule 7**: Intimation of Personal Data Breach)  
**Parallel India Obligation:** CERT-In Directions (April 2022) require reporting specified cybersecurity incidents within **6 hours** of noticing/being notified.

---

## Phase 1: Immediate Containment & Evidence Preservation (Hours 0–6)
- [ ] **Contain the leak:** Revoke exposed API keys/credentials, restrict file permissions (`chmod 600`), or disable the affected endpoint/bucket.
- [ ] **Preserve logs:** Copy affected server, access, and AI chat logs to read-only storage with UTC timestamps and SHA-256 hashes.
- [ ] **Assess scope:** Identify what categories of personal data were exposed (emails, phone numbers, financial/gov IDs), approximate record count, and whether data was encrypted or masked.
- [ ] **CERT-In check (6-hour clock):** Determine if the incident triggers mandatory 6-hour reporting to CERT-In and file if applicable.

## Phase 2: Prompt Initial Intimation (Without Delay — Rule 7(1) & 7(2)(a))
Notify **affected Data Principals** (concise, plain language via registered contact) and submit initial notice to the **Data Protection Board of India (DPB)**:
- [ ] **Description of the breach:** Nature, extent, timing, and location of the personal data breach.
- [ ] **Likely consequences:** Plain-language explanation of potential risks to affected individuals (e.g., phishing, identity misuse).
- [ ] **Mitigation measures:** Immediate steps already taken and planned to reduce risk.
- [ ] **User safety advice:** Actionable steps affected individuals can take (e.g., password reset, MFA, watching for scam calls/SMS).
- [ ] **Point of contact:** Business contact details of the DPO or authorized responder handling queries.

## Phase 3: Detailed Report to the Data Protection Board (Within 72 Hours — Rule 7(2)(b))
Submit updated findings to the DPB within **72 hours** of becoming aware of the breach (or request a written extension if investigation is ongoing):
- [ ] **Updated facts:** Confirmed root cause, exact timeline (UTC), affected systems, and final record count.
- [ ] **Responsible party details:** Broad facts relating to the person/actor who caused the breach, if identified.
- [ ] **Remedial measures:** Technical and organizational safeguards deployed to prevent recurrence (e.g., secret scanning, automated PII masking, least-privilege IAM).
- [ ] **Notification proof:** Record confirming when and how affected Data Principals were notified.

## Phase 4: Post-Incident Review (Day 4–14)
- [ ] Re-run `python3 src/audit.py <target>` to verify zero residual unmasked PII, hardcoded secrets, or weak permissions.
- [ ] Retain incident investigation records and audit logs for at least **1 year** (Rule 6(1)(c)).
