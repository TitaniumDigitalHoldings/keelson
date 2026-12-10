# STANDARDS MAP

How this project's security layers line up with the automotive standards for cybersecurity and software updates. This project is **designed to align with** these standards. It is not certified or compliant with any of them: certification and type approval apply to a carmaker's processes and vehicle types, not to a hackathon entry.

How to read the table:

- **What the standards ask** is our paraphrase, with the paragraph or clause it comes from. ISO/SAE 21434 and ISO 24089 are paid standards; we cite clause titles from ISO's public preview and scope pages only.
- **Implemented** names the file and function that does it. **Tested by** names the test or log that proves it. Both columns stay empty until the code and its test exist (RULEBOOK W5: unproven is not claimed).
- **What production would add** is the honest gap between this project and a vehicle on the road.

Status: skeleton, 2026-12-10. Columns are filled as each item ships.

## Requirement areas

| # | Area | What the standards ask | Implemented | Tested by | What production would add |
|---|---|---|---|---|---|
| A1 | Authenticity and integrity of updates | R156 7.2.1.1: protect updates against compromise and invalid updates. R156 7.1.3.1 and 7.1.3.2: protect updates from manipulation before they start and protect the delivery system. R155 Annex 5 Part A threats 12.1, 12.2, 12.3 (fabricated or manipulated update software, over the air or local) with mitigation M16 (secure update procedures). Uptane 5.4.4.3 to 5.4.4.6 (signature thresholds on every role) and 5.4.3.4 (hash and length check of the image). ISO/SAE 21434 clause 10 (implement and verify cybersecurity requirements) and clause 13 (updates). ISO 24089 scope: update package assembly and deployment. | | | Keys held in an HSM or other hardware root of trust; secure boot chain that verifies the updater itself. |
| A2 | Resilience to a compromised server or key | R155 Annex 5 Part A threat 12.4 (software provider keys compromised) with mitigation M11 (secure key storage). Uptane 5.4.4.2 steps 10 to 12 (Director and Image repositories must agree, so one compromised repository is not enough), 5.4.4.3 (Root rotation), Deployment Best Practices (offline Root keys, thresholds). | | | Offline key ceremony, key custody procedures, threshold signing by named administrators. |
| A3 | Rollback protection | Uptane 4.3.3 (rollback attack), 5.4.4.3 to 5.4.4.6 (metadata version never decreases), 5.4.3.4 step 5 and 5.4.4.2 step 12.3 (release counter never decreases). R156 7.1.3.1 (protect against manipulation before update). | | | Release counters stored in tamper-resistant storage (for example a hardware monotonic counter). |
| A4 | Freeze and replay protection | Uptane 4.3.2 (freeze attack), 5.4 (ECUs need a secure source of time), expiry checks in 5.4.4.3 to 5.4.4.6; 5.2.3.1 (Director metadata with no images carries a vehicle identifier against replay). | | | A secure time source such as NTS-protected NTP or Roughtime, as the Deployment Best Practices suggest. |
| A5 | Right software to the right ECU (mix-and-match, wrong target) | Uptane 4.3.3 (mix-and-match), 5.4.4.5 (Snapshot ties Targets versions together), 5.4.4.6 (ECU identifiers unique and present in the vehicle), 5.4.3.4 steps 2 to 4 (hardware identifier and filename valid for this ECU). R156 7.1.1.5 to 7.1.1.7 (identify target vehicles, confirm compatibility with the last known configuration). | | | Dependency resolution on the Director against a real vehicle inventory database. |
| A6 | Bounded input (endless data, resource exhaustion) | Uptane 4.3.2 and 4.3.3 (slow retrieval, endless data); byte limits on Root and Timestamp downloads in 5.4.4.3 and 5.4.4.4. R155 Annex 5 Part A threat 13.1 (updates denied) with mitigation M3 (back-end controls). | | | Transport timeouts and rate limits tuned per vehicle network. |
| A7 | Failure recovery | R156 7.2.2.1.1: restore the previous version after a failed or interrupted update, or put the vehicle in a safe state. R156 7.2.2.1.2: only start when there is enough power to finish or recover. ISO 24089 scope: update execution at vehicle and ECU level. | | | Power-state preconditions from the vehicle; recovery validated on real ECUs. |
| A8 | Version tracking and reporting | R156 7.1.1.2 to 7.1.1.4: uniquely identify software versions, with integrity data, and track configuration before and after updates. R156 7.2.1.2.3: protect software version identifiers against unauthorized change. Uptane 5.4.2.1.1 and 5.4.2.1.2 (signed vehicle and ECU version manifests). | | | RXSWIN management and readout over the standard diagnostic interface; carmaker records kept for authorities (R156 7.1.2). |
| A9 | Least privilege on the vehicle | R155 7.3.4: proportionate mitigations against identified risks. RULEBOOK S9. | | | Mandatory access control reviewed as part of the vehicle's security concept. |
| A10 | Threat analysis | R155 7.2.2.2 (b) and (c) and 7.3.3: identify, assess and treat risks, covering Annex 5 Part A. ISO/SAE 21434 clause 15 (threat analysis and risk assessment methods). Uptane section 4 (threat model and attack classes). | | | A full TARA for the vehicle type, owned by the carmaker. |
| A11 | Testing of security measures | R155 7.3.6: test that the security measures work before approval. ISO/SAE 21434 clause 10 (verification) and clause 11 (cybersecurity validation). | | | Independent penetration testing and validation at vehicle level. |
| A12 | Attack detection and evidence | R155 7.3.7: detect attacks and support forensic analysis. Uptane 5.4.2.1.2 (ECU version report carries an indicator of any detected attack). | | | Fleet-wide monitoring in a vehicle security operations center. |
| A13 | Same protection on every delivery path | R155 Annex 5 Part A threats 12.1 (over the air) and 12.2 (local or physical). Uptane verification does not depend on the transport. R156 7.1.4 (over-the-air specific process items). | | | Dealer tool authentication and workshop process. |

## Sources

| Source | Publisher | Version | URL | License or access | Used for |
|---|---|---|---|---|---|
| UN Regulation No 155, cyber security and cyber security management system | UNECE; published in the EU Official Journal L 82, 9.3.2021, p. 30 | as published 2021 | https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:42021X0387 | Public | Paragraphs 7.2.2.2, 7.3.3, 7.3.4, 7.3.6, 7.3.7; Annex 5 |
| UN Regulation No 156, software update and software update management system | UNECE; published in the EU Official Journal L 82, 9.3.2021, p. 60 | as published 2021 | https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:42021X0388 | Public | Paragraphs 7.1 and 7.2 |
| ISO/SAE 21434 Road vehicles, cybersecurity engineering | ISO and SAE International | 2021 | https://www.iso.org/standard/70918.html | Paid; clause titles from the public preview only | Clauses 10, 11, 13, 15 |
| ISO 24089 Road vehicles, software update engineering | ISO | 2023 (Amd 1:2024 exists) | https://www.iso.org/standard/77796.html | Paid; scope statement only | Scope-level mapping; clause-level mapping needs the purchased text |
| Uptane Standard for Design and Implementation (IEEE-ISTO 6100) | Uptane | 2.1.0 | https://uptane.org/docs/2.1.0/standard/uptane-standard | Community Specification License 1.0 | Sections 4, 5.2, 5.4 |
| Uptane Deployment Best Practices | Uptane | 2.1.0 | https://uptane.org/docs/2.1.0/deployment/best-practices | Apache-2.0 | Key layout, thresholds, expiry, time |
