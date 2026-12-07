# Faculty Project Review Explanation

**Project Title:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Audience:** Final-Year B.Tech CSE (AI/ML) Project Review & Viva  
**Current Verified Baseline:** `master` (`c4fed0f36689b895d3f5f8f8bc9b72ab924420cd`)  

---

## 1. Simple Project Introduction

Our project builds a **Security Operations Console** for AI-based network intrusion detection. Instead of blindly trusting an AI model file saved on disk, the system verifies the model's cryptographic SHA-256 fingerprint against a blockchain smart contract (`ModelRegistry.sol`) **before** loading it into memory. Once verified and loaded, a two-stage Random Forest pipeline inspects network flow records from the UNSW-NB15 benchmark dataset completely **off-chain** (with zero per-flow blockchain queries) and gives human operators deterministic security advisories.

---

## 2. Practical Problem Addressed & Existing Limitations

In a typical ML intrusion detection setup used as our comparison baseline (ML-only without provenance gating):
1. **Unverified Model Artifacts:** An ML-only baseline may load an unauthorized or tampered `.joblib` file silently whenever deserialization succeeds.
2. **Unbound Runtime Decisions:** Conventional pipelines often treat binary detection and multi-class attack naming as a black box without separating pre-load trust from per-flow inference latency.
3. **Lack of Operational Lifecycle Visibility:** Operators need clear visibility into verification outcomes, blocked loads, inference decisions, and model limitations (including that model confidence scores do not guarantee correctness).

---

## 3. Proposed Solution & Application Architecture

```text
[Ganache Local EVM: ModelRegistry.sol] <--- (1) Pre-Load SHA-256 Verification Only
                 │
                 ▼ (Authorized Digest Match)
[FastAPI Backend + Exact-Byte Gate]
   ├── ModelService (Stage 1 & Stage 2): Snapshot SHA-256 + io.BytesIO joblib.load()
   ├── HierarchicalService: Stage 1 (Benign/Attack) -> Conditional Stage 2 (9 Attack Classes)
   ├── AuditService: Local SQLite (backend/data/audit.db, no raw 42-feature payloads)
   └── DatasetService: UNSW_NB15_testing-set.csv (175,341 flows, ground truth quarantined)
                 ▲
                 │ REST API
[React / Vite 7-Workspace SOC Console] (http://localhost:5173/)
```

---

## 4. Complete Application Workflow

1. **Startup (`UNVERIFIED / UNLOADED`):** Both models start locked fail-closed (`AUTO_VERIFY_ON_STARTUP=false`, browser reload calls `POST /model/session/reset`).
2. **Verify & Load:** The operator explicitly verifies Stage 1 (`iot-ids-rf`) and Stage 2 (`iot-ids-attack-classifier`) against `ModelRegistry.sol`, then explicitly loads each via exact-byte snapshot validation.
3. **Intrusion Detection:** The operator selects an authentic 42-feature UNSW-NB15 flow (or custom JSON) and runs hierarchical inference. Benign flows bypass Stage 2; Attack flows invoke Stage 2 and attach an advisory.
4. **Monitoring & Auditing:** `Dashboard` displays full-history SQLite totals (`GET /audit/summary`) plus bounded analytics, while `Audit Log` lets the operator inspect individual events.
5. **Security Testing:** The operator can run controlled negative tests (Stage 1 replacement, Stage 2 replacement, missing artifact, unregistered version) and restore canonical artifacts.

---

## 5. Explanation of All Seven Workspaces

The 7-workspace console follows a logical operational progression (`Security Solution -> Model Security -> Intrusion Detection -> Dashboard -> Security Testing -> Audit Log -> Research Results`):

1. **Security Solution:**
   - *What it is:* Primary lifecycle gate for Stage 1 and Stage 2.
   - *Why we need it:* Enforces decoupled `Verify` -> `Load` before any inference is allowed.
   - *Operator action:* Toggle Stage 1 / Stage 2, click `VERIFY AUTHORIZED MODEL`, then `LOAD MODEL`.
   - *Internal flow:* `POST /model/verify` queries Ganache; `POST /model/load` validates an immutable byte snapshot and loads from `io.BytesIO`.
   - *Output:* `VERIFIED`, `LOADED (Active Memory)`, and 7-stage gate indicators.
2. **Dashboard:**
   - *What it is:* Operational overview of system readiness, full-history totals, bounded analytics charts, and the latest 10 events.
   - *Why we need it:* Gives a single-glance health and operational history view without mixing offline research metrics.
   - *Operator action:* Inspect status cards, refresh summary/analytics, or jump to Audit Log.
   - *Output:* `Operational Audit History` (`GET /audit/summary`) and `Operational Analytics` (latest `2,000` events).
3. **Intrusion Detection:**
   - *What it is:* Interactive UNSW-NB15 testing workbench (`175,341` flows).
   - *Why we need it:* Demonstrates off-chain hierarchical classification, advisory guidance, and post-inference ground-truth comparison.
   - *Operator action:* Filter/search/select a record (e.g., `#000018`, `#048933`, `#047912`) and click `ANALYZE NETWORK FLOW`.
   - *Output:* Stage 1 verdict, Stage 2 category (if Attack), deterministic advisory, latency (ms), and quarantined Ground Truth. Selecting a new record immediately clears any stale prediction.
4. **Model Security:**
   - *What it is:* Detailed blockchain provenance and 64-hex SHA-256 digest inspector.
   - *Why we need it:* Shows the exact on-chain contract address, registrant address, timestamp, and Stage 1 / Stage 2 hash comparison.
5. **Security Testing:**
   - *What it is:* Controlled negative-test console with 4 negative security scenarios (`Stage 1 Replacement`, `Stage 2 Replacement`, `Missing Artifact`, `Unregistered Version`) and 1 canonical recovery control (`Restore Canonical Models`).
   - *Why we need it:* Proves fail-closed rejection (`HASH_MISMATCH`, `FILE_NOT_FOUND`, `NOT_REGISTERED`) without touching canonical `.joblib` files.
6. **Audit Log:**
   - *What it is:* Paginated viewer over local unanchored SQLite `backend/data/audit.db` (`security_events`) with event-type filters and JSON inspection modal.
   - *Why we need it:* Lets evaluators inspect recorded operational events while excluding raw 42-feature input vectors from recorded events.
7. **Research Results:**
   - *What it is:* Static offline benchmark evaluation on the full `175,341`-flow UNSW-NB15 testing set (`90.30%` Stage 1 accuracy, `75.05%` full 10-class hierarchical accuracy, `51.43%` routed Stage 2 Macro F1, `32.06 ms` inference, and the `Fuzzers` cascade bottleneck), complemented by our Phase 7D.16 dataset overlap investigation (`1,302` shared 42-feature vectors; non-overlapping subset Stage 1 accuracy `90.06%`, full hierarchical accuracy `74.83%`).

---

## 6. Role of AI & Role of Blockchain

- **Role of AI:** Two off-chain Random Forest models: Stage 1 (`100` trees, `max_depth=20`) separates Benign vs. Attack; Stage 2 (class-weighted `balanced`) classifies Attack flows into 9 UNSW-NB15 attack categories. Confidence scores reflect tree vote proportions and do **not** guarantee correctness; advisories are deterministic guidance only, with **no** automated firewall enforcement.
- **Role of Blockchain:** `ModelRegistry.sol` on local Ganache acts as a lightweight provenance registry storing `bytes32` SHA-256 hashes, versions, and registrant timestamps. Blockchain is used for model registration, verification (`POST /model/verify`), and relevant security operations (`Security Testing`), while steady-state per-flow inference uses **zero** blockchain queries.

---

## 7. Practical 10-Minute Faculty Review Narrative

> *"Good morning/afternoon. Our project addresses a practical gap in AI-driven intrusion detection: how do we verify that the ML model making security decisions has not been tampered with, without slowing down per-flow network inference?*
>
> *We separate trust from inference. On the **Security Solution** tab, both our Stage 1 binary detector (`iot-ids-rf`) and Stage 2 attack classifier (`iot-ids-attack-classifier`) start `UNVERIFIED` and `UNLOADED`. When we click **Verify**, the backend computes the local SHA-256 hash and checks it against `ModelRegistry.sol` on Ganache. When we click **Load**, our Phase 7D.13 exact-byte loader reads the file into a bounded immutable byte snapshot, re-checks the SHA-256, and deserializes strictly from memory (`io.BytesIO`).*
>
> *Next, in **Intrusion Detection**, we test authentic UNSW-NB15 flows completely off-chain (`0` blockchain queries per flow). For benign `#000018`, Stage 1 predicts Normal (`57.0%`) and bypasses Stage 2. For `#048933`, Stage 1 flags Attack (`100.0%`) and Stage 2 correctly classifies `Exploits` (`89.9%`), attaching an operator advisory—human approval is always required, with zero automatic firewall blocking. We also transparently show `#047912`, where Stage 1 detects Attack (`98.9%`) but Stage 2 confuses `Backdoor` as `DoS` (`44.0%`).*
>
> *In **Dashboard** and **Audit Log**, we view full-history SQLite statistics (`GET /audit/summary`) and privacy-preserving audit records (excluding raw 42-feature vectors). In **Security Testing**, we run Stage 1 replacement, Stage 2 replacement (`HASH_MISMATCH`, blocking both hierarchical inference and automatic binary fallback), missing artifact (`FILE_NOT_FOUND`), and unregistered version (`NOT_REGISTERED`) tests—then restore canonical models back to `UNVERIFIED / UNLOADED`.*
>
> *Finally, **Research Results** documents our full `175,341`-flow benchmark (`90.30%` Stage 1 accuracy, `51.43%` routed Macro F1, and the `Fuzzers` recall bottleneck at `14.83%`). Current limitations—including dataset-based input, local Ganache, and local unanchored SQLite audit storage (planned for Phase 7E)—are explicitly disclosed."*

---

## 8. Current Limitations & Main Contributions

- **Main Contributions:** Exact-byte pre-deserialization gate, zero per-flow blockchain overhead, two-stage hierarchical classification with deterministic human-in-the-loop advisories, 5-scenario fail-closed security testing, and full-history operational telemetry.
- **Current Limitations:** Uses UNSW-NB15 dataset/JSON input (not live NIC capture), local deterministic Ganache (not mainnet), local unanchored SQLite audit store (not blockchain-anchored), single-operator shared backend state across browser tabs, and imperfect ML recall on `Fuzzers`/`Analysis`/`Worms`.
