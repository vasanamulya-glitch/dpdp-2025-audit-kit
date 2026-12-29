# DPDP Rules 2025 — Consent Notice & Consent Manager Checklist

**Statutory Basis:** DPDP Act, 2023 (Sections 5 & 6) · DPDP Rules, 2025 (**Rule 3**: Notice by Data Fiduciary; **Rule 4**: Consent Managers)

Use this checklist before launching any web form, mobile onboarding flow, or AI/LLM feature that collects personal data from users in India.

---

## 1. Clear & Standalone Notice (Rule 3)
- [ ] Notice is presented **independently** (not buried inside long Terms & Conditions or a Privacy Policy).
- [ ] Written in **clear, plain language** so a Data Principal can give specific, informed consent.
- [ ] Available in **English** or any language listed in the **Eighth Schedule** of the Constitution of India (user's choice).

## 2. Mandatory Disclosures (Rule 3)
- [ ] **Itemized description of personal data** being collected (e.g., email, phone number, device identifiers).
- [ ] **Specific purpose(s)** for processing each category of personal data.
- [ ] **Itemized goods, services, or uses** enabled by that processing.
- [ ] **Direct communication link** (website/app link) to withdraw consent with the **same ease** as giving it.
- [ ] Clear link/instructions to exercise **Data Principal rights** (access, correction, erasure, nomination) and file a grievance.
- [ ] Information on how to make a complaint to the **Data Protection Board of India (DPB)**.

## 3. AI / LLM Feature Add-On Checks
- [ ] Explicitly discloses if user prompts, chat logs, or uploaded files are sent to third-party AI/LLM APIs.
- [ ] Separates optional **AI model training consent** from core service usage (no bundled dark patterns).
- [ ] Confirms automated PII redaction/masking runs before prompts are logged or stored.

## 4. Consent Manager Readiness (Rule 4 — if applicable)
- [ ] If integrating a registered Consent Manager, consent records are machine-readable, auditable, and interoperable.
- [ ] Consent artifacts and withdrawal logs are retained securely with UTC timestamps.
