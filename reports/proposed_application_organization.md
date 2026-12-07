# Proposed Application & Project Organization

**Baseline:** `master @ c4e81fc086dded93e2136c1fe166fd1d158bec5b`  
**Status:** Proposed Target Blueprint (`PENDING USER APPROVAL` — Not Yet Implemented)

---

## 1. Navigation Order & Default Landing Workspace

| Position | Current Navigation Order | Proposed Navigation Order | Change? | Reason |
| :---: | :--- | :--- | :---: | :--- |
| **1 (Default)** | `Security Solution` | `Security Solution` | **Keep** | Reinforces the core fail-closed blockchain provenance gate immediately upon opening the app. |
| **2** | `Dashboard` | `Dashboard` | **Keep** | Provides live operational readiness, full-history SQLite totals, and recent events right after authorization. |
| **3** | `Intrusion Detection` | `Intrusion Detection` | **Keep** | Primary operational AI detection workbench (`Select -> Inspect -> Analyze -> Advisory -> Ground Truth`). |
| **4** | `Model Security` | `Model Security` | **Keep** | Forensic on-chain registry ledger (`ModelRegistry.sol` address, registrant, timestamp, 64-hex digests). |
| **5** | `Security Testing` | `Security Testing` | **Keep** | Controlled negative security simulations + canonical recovery. |
| **6** | `Audit Log` | `Audit Log` | **Keep** | Forensic SQLite event table & JSON inspection (ready for Phase 7F hash-chain/anchoring columns). |
| **7** | `Research Results` | `Research Results` | **Keep** | Offline scientific evaluation on `175,341` UNSW-NB15 records, cleanly separated from live session telemetry. |

---

## 2. Side-by-Side Workspace Component Order

### 2.1 Global Header (`Header.jsx`)
- **Current:** Brand + `Active Model: iot-ids-rf:v1.0.0` | `Verification Badge` | `Blockchain: CONNECTED/DISCONNECTED` | `Model: LOADED/UNLOADED (Readiness)` | `Refresh`.
- **Proposed:** Same clean 4-pill layout, updating `Active Model` to show `Stage 1 (+ Stage 2)` when `hierarchicalReady` is active (`ORG-12`).

### 2.2 Workspace 1 — `Security Solution` (`SecuritySolutionOverview.jsx`)
- **Current:** Title -> Fail-closed alert -> Verification error -> 5-box Pipeline Posture (including Latest Inference & Advisory) -> `Model Trust & Verification` (Stage 1/2 toggle, metadata, Verify/Load, Causal Decision, Full Digest Comparison, 7-Stage Gate) -> `Workspace Shortcuts` -> Bottom `Hash Mismatch Detected` card.
- **Proposed:** Title -> Fail-closed / Verification error alert -> Concise Gate Posture Strip -> `Model Trust & Verification` (Stage 1/2 toggle -> Artifact summary -> `Verify` -> `Load` -> Causal Decision -> Concise Digest Match Status + link to `Model Security` for full 64-hex forensics -> 7-Stage Gate) -> `Workspace Shortcuts`. *(Removes redundant bottom `Hash Mismatch Detected` box, `ORG-07`.)*

### 2.3 Workspace 2 — `Dashboard` (`Dashboard.jsx` + `AnalyticsSection.jsx`)
- **Current:** 4 System Status cards -> `Detection & Verification Summary` (5 full-history cards) -> `AnalyticsSection` (6 bounded-window cards repeating 4 summary metrics + 4 charts) -> `Recent Security Events` (10 rows) -> 3 Workspace Shortcuts.
- **Proposed:** 4 System Status cards -> `Operational Audit History` (5 full-history cards from `GET /audit/summary`) -> `Operational Analytics` (Bounded `2,000`-event window: `Observed Mean Latency` summary + 4 distribution charts, removing the 4 duplicated count cards, `ORG-05`) -> `Recent Security Events` (10 rows) -> 3 Workspace Shortcuts.

### 2.4 Workspace 3 — `Intrusion Detection` (`IntrusionDetection.jsx`)
- **Current & Proposed Order (Preserved):** Engine Readiness -> Dataset Info & Eval Scope -> Locked/Error alerts -> `Network-Flow Input Record` (Dataset/Custom toggle -> Filters/Search/Random -> 25-row Table -> Pagination -> Selected Flow Details + 42-Feature Expander -> Pipeline Mode -> `ANALYZE NETWORK FLOW`) -> `Detection & Advisory Results` (Latency -> Stage 1 -> Stage 2 / Binary-Only / Bypassed -> Deterministic Advisory -> Quarantined Ground Truth). *(Code split internally into `DatasetBrowser`, `FlowInspector`, `DetectionResults`, `ORG-09`.)*

### 2.5 Workspace 4 — `Model Security` (`ModelSecurity.jsx`)
- **Current & Proposed Order (Preserved):** Header + Status Badge -> Error Banner -> `Target Model Governance` (Stage 1/2 toggle, metadata, Contract/Registrant/Timestamp, Verify & Load convenience buttons) -> `SHA-256 Digest Comparison` (`Short Form` / `Full 64-Hex`, Local vs Registered, Verdict).

### 2.6 Workspace 5 — `Security Testing` (`SecurityTesting.jsx`)
- **Current:** Header -> Info banner -> Error panel -> `Verification Scenarios` (all 5 buttons together) -> `Execution Telemetry`.
- **Proposed:** Header -> Info banner -> Error panel -> **Group A: Negative Security Scenarios** (4 buttons: Stage 1 Replacement, Stage 2 Replacement, Missing Artifact, Unregistered Version) + **Group B: Canonical Recovery** (`Restore Canonical Models` visually separated, `ORG-06`) -> `Execution Telemetry`.

### 2.7 Workspace 6 — `Audit Log` (`AuditLog.jsx`)
- **Current & Proposed Order (Preserved):** Header + `Refresh` -> `Filter events by type` -> 8-column UTC table -> Pagination -> Unanchored SQLite Boundary Notice -> `Security Event Details` Modal. *(Phase 7F will add `entry_hash` / `chain_status` / `anchor_tx` here.)*

### 2.8 Workspace 7 — `Research Results` (`ResearchResults.jsx`)
- **Current:** Warning banner -> Stage 1 -> Stage 2 -> Latency Profiling -> Cascade Error Analysis.
- **Proposed (`ORG-08`):** Warning banner -> **1. Dataset & Methodology** -> **2. Stage 1 Binary Detection** -> **3. Stage 2 Attack Classification** -> **4. End-to-End Hierarchical Performance (`75.05%` Acc, `49.74%` Macro F1)** -> **5. Limitations & Overlap Sensitivity (`1,302` shared vectors, `90.06%` non-overlapping Acc, `Fuzzers` cascade)** -> **6. Provenance & Latency Overhead**.

---

## 3. Recommended System Architecture & Directory Hierarchy

### 3.1 Proposed Backend Architecture (`ORG-04`)
```text
backend/
├── main.py                  # Slim app factory + lifespan + router registration
├── config.py                # Settings + env resolution
├── schemas.py               # Pydantic request/response contracts
├── routers/                 # health.py, models.py, inference.py, security_testing.py, audit.py, dataset.py
├── services/                # model_service, verification_service, prediction_service,
│                            # hierarchical_service, dataset_service, audit_service, security_testing_service
└── data/                    # Live audit.db only
```

### 3.2 Proposed Documentation Hierarchy (`ORG-02`)
```text
reports/
├── README.md                                  # Master documentation index & reading order
├── complete_application_working_explanation.md
├── comprehensive_project_review.md
├── project_review_findings.md
├── project_review_explanation.md
├── project_live_demo_guide.md
├── project_organization_review.md
├── project_organization_findings.md
├── proposed_application_organization.md
├── project_reorganization_plan.md
├── phase7d16_research_consistency_report.md
├── phase7d16_validation_report.md
├── application_walkthrough/phase7d16/         # Current 15 screenshots
├── figures/                                   # 16 scientific figures
└── history/                                   # Phases 3–7D.15 historical reports & older PNGs
```

### 3.3 Recommended Development Roadmap (`ORG-01`)
1. **Immediate Pre-7F Cleanup (Optional, Low-Risk):** Docs index (`ORG-02`), unified Stage 1+2 registration script (`ORG-03`), `Dashboard`/`ResearchResults`/`SecurityTesting` UI clarity (`ORG-05`, `ORG-06`, `ORG-08`).
2. **Phase 7F (Core Academic Priority):** **Blockchain-Anchored Tamper-Evident Auditing** (`prev_hash` / `entry_hash` in SQLite + periodic Merkle/batch root anchoring on-chain) — completes the *"Tamper-Evident Auditing"* title requirement and resolves **Finding C**.
3. **Phase 7E (Post-7F):** Advanced Blockchain Authorization (key management / role-based governance).
4. **Phases 8–12 (Optional Practical Extensions):** Simulated blocking, live NIC capture, real-time feature extraction, actual blocking, advanced monitoring.
5. **Phases 13–14:** Final security & performance evaluation + final thesis/deployment packaging.
