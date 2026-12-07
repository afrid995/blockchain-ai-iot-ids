# Final Project Scope and Development Roadmap

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Accepted Baseline:** `master @ a7a7a6a3fac81b481929bfa817426640ba20d76d`  
**Regression Baseline (Inherited):** `168` backend + `125` frontend = `293` passed; Production build: `PASS`

---

## 1. Final Approved Project Scope

The system continues using the canonical **UNSW-NB15** benchmark partitions (`UNSW_NB15_training-set.csv`, `UNSW_NB15_testing-set.csv`) and the existing trained two-stage Random Forest artifacts (`ids_model.joblib`, `attack_classifier.joblib`) registered on `ModelRegistry.sol`.

### Core Research Objectives
1. **Blockchain-Based Model Provenance (Completed — Phases 1–7D.17):** Pre-load SHA-256 verification against `ModelRegistry.sol`, exact-byte snapshot deserialization (`io.BytesIO`), `RLock` + lifecycle epoch synchronization, and zero per-flow blockchain queries during steady-state inference.
2. **Blockchain-Anchored Tamper-Evident Auditing (Phase 7E — Renamed from Phase 7F):** Canonical event serialization, sequential SHA-256 hash chaining in SQLite, periodic/explicit checkpoint anchoring on `AuditAnchorRegistry.sol`, and independent integrity verification.
3. **Dataset-Based Intrusion Prevention Simulation (Phase 8):** Flow-level allow/reject enforcement inside a simulated protected-service delivery path using authentic UNSW-NB15 records, protected by the Phase 7E audit chain.

---

## 2. Permanently Excluded Functionality

The following capabilities are **permanently excluded** from this project scope:
- Original Phase 7E (*Advanced Blockchain Model Authorization*): model revocation, multi-administrator approvals, role-based authorization, and governance workflows.
- Synthetic attacker or device identities, device-level simulated blocking, and attacker blocklists.
- Live packet capture, real-time network feature extraction, and live network traffic detection.
- Actual attacker blocking and OS-level firewall integration (`iptables`, Windows Firewall, socket drops).
- Advanced advisory reports, downloadable advisory PDFs, and advisory acknowledgement/review workflows (existing deterministic advisories are preserved).

---

## 3. Final Development Roadmap (`7E -> 8 -> 9 -> 10 -> 11`)

| Phase | Title | Scope & Key Deliverables | Dependencies |
| :---: | :--- | :--- | :--- |
| **7E** | **Blockchain-Anchored Tamper-Evident Auditing** | Subphases `7E.1`–`7E.8`: Architecture/threat model -> Canonical serialization & hash chain -> `AuditAnchorRegistry.sol` -> Backend anchoring & verification -> `Audit Log` & `Dashboard` UI -> Tamper demos -> Overhead experiments -> Regression acceptance. | Accepted `7D.17` baseline |
| **8** | **Dataset-Based Intrusion Prevention Simulation** | Simulated protected-service delivery path allowing predicted Benign flows and rejecting predicted Malicious flows, logging prevention decisions to the Phase 7E audit chain. | Phase 7E |
| **9** | **Integrated System and Security Validation** | End-to-end functional, security, and fail-closed validation across provenance, detection, prevention simulation, and tamper-evident auditing. | Phase 8 |
| **10** | **Final Research and Performance Evaluation** | Consolidated empirical benchmarks (ML accuracy/limitations, verification/loading/inference latency, audit chaining & anchoring overhead). | Phase 9 |
| **11** | **Final Documentation and Project Delivery** | Final thesis/viva documentation, walkthrough evidence, and delivery packaging. | Phase 10 |

*(All historical roadmaps referencing Phase 7F or advanced model authorization Phase 7E are superseded.)*
