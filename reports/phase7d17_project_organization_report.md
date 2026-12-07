# Phase 7D.17 — Project Organization and Workflow Alignment Report

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Branch:** `phase7d17-project-organization` (branched from `master @ c4e81fc086dded93e2136c1fe166fd1d158bec5b`)  
**Inherited Baseline:** `161` backend + `119` frontend = `280` passed; Production build: `PASS`

---

## 1. Approved Change Register Status (`ORG-01`–`ORG-19`)

| ID | Summary | Final Status |
| :--- | :--- | :---: |
| **ORG-01** | Development roadmap correction (Phase 7F before 7E; Phases 8–12 optional) | **IMPLEMENTED AND VALIDATED** |
| **ORG-02** | Central documentation index (`reports/README.md`) without bulk file movement | **IMPLEMENTED AND VALIDATED** |
| **ORG-03** | Unified Stage 1 + Stage 2 registration (`blockchain/scripts/register_model.py --target stage1|stage2|all`) | **IMPLEMENTED AND VALIDATED** |
| **ORG-04** | Extract `backend/services/security_testing_service.py` (preserving endpoints & `lifecycle_lock`); full router migration deferred | **IMPLEMENTED AND VALIDATED (Service Extracted; Router Migration DEFERRED)** |
| **ORG-05** | Remove redundant bounded count cards in `AnalyticsSection.jsx` | **IMPLEMENTED AND VALIDATED** |
| **ORG-06** | Separate Negative Security Scenarios (4) from Canonical Recovery (1) in `SecurityTesting.jsx` | **IMPLEMENTED AND VALIDATED** |
| **ORG-07** | Reorganize `SecuritySolutionOverview.jsx`, remove redundant bottom mismatch card, add shortcut preserving stage to `Model Security` | **IMPLEMENTED AND VALIDATED** |
| **ORG-08** | Add Dataset/Methodology, `75.05%` Hierarchical summary, and Phase 7D.16 Overlap Sensitivity to `ResearchResults.jsx` | **IMPLEMENTED AND VALIDATED** |
| **ORG-09** | `IntrusionDetection.jsx` source decomposition | **DEFERRED** |
| **ORG-10** | Historical database & experiment script relocation | **DEFERRED** (roles documented in `README.md`) |
| **ORG-11** | Hashing utility consolidation (`ml/dataset.py` vs `core/hashing.py`) | **DEFERRED** |
| **ORG-12** | Global Header Active Models display (`Header.jsx`) for Stage 1 + Stage 2 | **IMPLEMENTED AND VALIDATED** |
| **ORG-13** | Domain-based naming for new tests (`test_unified_registration_and_security_service.py`, `project_organization_alignment.test.jsx`) while preserving historical phase tests | **IMPLEMENTED AND VALIDATED** |
| **ORG-14** | Preserve accepted security, state synchronization, and research reproducibility baseline | **IMPLEMENTED AND VALIDATED** |
| **ORG-15** | Navigation reordering (`Security Solution -> Model Security -> Intrusion Detection -> Dashboard -> Security Testing -> Audit Log -> Research Results`) | **IMPLEMENTED AND VALIDATED** |
| **ORG-16** | Clear workspace primary responsibilities across all 7 tabs | **IMPLEMENTED AND VALIDATED** |
| **ORG-17** | Consolidate detailed prediction/advisory focus into `Intrusion Detection` | **IMPLEMENTED AND VALIDATED** |
| **ORG-18** | Reorganize `ResearchResults.jsx` into the 8-section scientific evaluation sequence | **IMPLEMENTED AND VALIDATED** |
| **ORG-19** | Place `Canonical Recovery` after `Execution Telemetry` in `SecurityTesting.jsx` with `Return to Security Solution` shortcut | **IMPLEMENTED AND VALIDATED** |

---

## 2. Navigation Order & Workspace Responsibilities

- **Before:** `Security Solution -> Dashboard -> Intrusion Detection -> Model Security -> Security Testing -> Audit Log -> Research Results`
- **After:** `Security Solution` *(Default)* -> `Model Security` -> `Intrusion Detection` -> `Dashboard` -> `Security Testing` -> `Audit Log` -> `Research Results`

| Workspace | Primary Responsibility |
| :--- | :--- |
| **Security Solution** | Model authorization (`Verify` -> `Load`), exact-byte gate, 7-stage lifecycle, and pipeline readiness |
| **Model Security** | Forensic blockchain registration metadata, contract/registrant details, and full 64-hex SHA-256 inspection |
| **Intrusion Detection** | UNSW-NB15 / Custom JSON input, Stage 1 + Stage 2 predictions, confidence, deterministic advisories, and quarantined ground truth |
| **Dashboard** | Live system status, full-history SQLite totals (`GET /audit/summary`), bounded (`2,000`) analytics charts/latency, and recent 10 events |
| **Security Testing** | 4 controlled negative scenarios -> execution telemetry -> separated canonical recovery |
| **Audit Log** | Paginated historical SQLite event investigation and JSON inspection |
| **Research Results** | 8-section offline scientific evaluation on `175,341` UNSW-NB15 test flows |

---

## 3. Component Order, Duplication Removal & Backend/Registration Alignment

- **`Header.jsx`:** Displays `Stage 1 (iot-ids-rf:v1.0.0) + Stage 2 (iot-ids-attack-classifier:v1.0.0)` when `HIERARCHICAL_READY` is active, Stage 2 fault status when faulted, and Stage 1 only when binary-only/locked.
- **`SecuritySolutionOverview.jsx`:** Reordered into Title -> Alerts -> Model Authorization -> Authorization Evidence (+ `Full Evidence in Model Security` shortcut preserving `selectedStage`) -> 7-Stage Gate Lifecycle -> Inference Pipeline Readiness -> Workspace Shortcuts; removed redundant bottom `Hash Mismatch Detected` card.
- **`Dashboard.jsx` & `AnalyticsSection.jsx`:** Preserved 5 full-history cards from `GET /audit/summary` and removed the 4 duplicated bounded count cards from `AnalyticsSection.jsx` (retaining `Observed Mean Latency`, `Analytics Sample Scope`, and all 4 distribution charts).
- **`SecurityTesting.jsx`:** Separated into `Negative Security Scenarios` (4 buttons) -> `Execution Telemetry` -> `Canonical Recovery` (always accessible, with `Return to Security Solution` shortcut).
- **`ResearchResults.jsx`:** Reorganized into Sections 1–8 (Dataset & Methodology -> Stage 1 -> Stage 2 [Oracle `N=119,341` vs Routed `N=103,611`] -> End-to-End Hierarchical [`75.05%` Acc] -> Research Limitations -> Dataset Overlap Sensitivity [`1,302` shared vectors, `90.06%` non-overlapping Acc] -> Model Provenance & Security -> Performance & Blockchain Overhead).
- **`blockchain/scripts/register_model.py`:** Unified `--target stage1|stage2|all` (default `all`) with safe skip on matching on-chain hash, rejection on local/on-chain hash mismatch, missing artifact, unavailable blockchain, or registry context mismatch, while preserving `register_phase2_model()`.
- **`backend/services/security_testing_service.py`:** Extracted ~450 lines of inline scenario/reset orchestration from `backend/main.py` using the shared `lifecycle_lock` and preserving all endpoints and contracts (`ORG-04`). Full router migration (`ORG-04` routers), `IntrusionDetection.jsx` decomposition (`ORG-09`), historical DB relocation (`ORG-10`), and hashing refactor (`ORG-11`) remain cleanly deferred.
- **`reports/README.md`:** Created central documentation index with role-based reading orders and test responsibility map.
