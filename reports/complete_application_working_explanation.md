# Complete Project Application Walkthrough & Component Explanation

**Project Title:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Repository:** `https://github.com/afrid995/blockchain-ai-iot-ids.git`  
**Active Branch & Baseline:** `phase7d16-research-documentation` (from `master` @ `c4fed0f36689b895d3f5f8f8bc9b72ab924420cd`)  
**Audience:** Final-Year B.Tech CSE (AI/ML) Developer & Evaluator Walkthrough  

---

## 1. Application Overview

### What the Application Does & Problem It Solves
Our application is a **Security Operations Console** for AI-driven network intrusion detection. It solves two practical problems together:
1. **Model Trust (Before Inference):** Before any AI model is allowed to inspect network traffic, the backend calculates the SHA-256 fingerprint of the local `.joblib` model file on disk and compares it against the trusted fingerprint stored in the `ModelRegistry.sol` smart contract on a local Ethereum blockchain (Ganache). If the file was modified, replaced, or unregistered, the backend **blocks loading (fail-closed)** and refuses all prediction requests (`HTTP 503`).
2. **Hierarchical Intrusion Detection (During Inference):** Once verified and explicitly loaded into memory, a two-stage Random Forest pipeline evaluates network flow records from the **UNSW-NB15** testing dataset (`175,341` records, `42` input features). Stage 1 (`iot-ids-rf`) decides **Benign vs. Attack**. Only if Stage 1 flags **Attack**, Stage 2 (`iot-ids-attack-classifier`) classifies the attack into one of **9 attack categories** and attaches a deterministic **human-in-the-loop security advisory**.

### Practical End-to-End Flow
- **Input:** An authentic 42-feature network flow record selected from `data/raw/UNSW_NB15_testing-set.csv` (or custom 42-feature JSON).
- **Processing:** Strictly off-chain ML inference (`0` blockchain calls per flow). Stage 1 predicts binary label; Stage 2 runs conditionally on Attack.
- **Output:** Stage 1 verdict & confidence, Stage 2 attack category & confidence (if Attack), deterministic advisory recommendation (Severity, Priority, Recommended Action, Operator Guidance), inference latency (ms), and post-inference ground-truth comparison.
- **Where Blockchain Is Involved:** Only during **model registration** (setup script) and **pre-load verification** (`POST /model/verify`). Never per network flow.
- **Where AI Models Are Involved:** Only inside `backend/services/prediction_service.py` and `backend/services/hierarchical_service.py` after passing the verification & loading gates.
- **Where Generated Information Is Stored:** Operational events (verifications, loads, predictions, advisories, tamper alerts, session resets) are stored locally in SQLite (`backend/data/audit.db`, table `security_events`), **excluding** raw 42-feature payloads.

---

## 2. Application Startup

When we start the project locally, five components come online in sequence:

```text
1. Ganache EVM (127.0.0.1:8545)
        ↓
2. Deploy ModelRegistry.sol ──> writes address to blockchain/deployment/deployment.json
        ↓
3. Register Stage 1 (iot-ids-rf) & Stage 2 (iot-ids-attack-classifier) on-chain
        ↓
4. FastAPI Backend (127.0.0.1:8000)
   ├── Reads deployment.json & .env
   ├── Connects to Ganache RPC + SQLite (backend/data/audit.db) + UNSW-NB15 CSV
   └── Initializes both models as UNVERIFIED / UNLOADED (AUTO_VERIFY_ON_STARTUP=false)
        ↓
5. React / Vite Frontend (localhost:5173)
   └── On mount/refresh: calls POST /model/session/reset ──> keeps models UNVERIFIED / UNLOADED
```

- **Why Models Start as `UNVERIFIED` and `UNLOADED`:** `backend/config.py` sets `AUTO_VERIFY_ON_STARTUP=false`, and `App.jsx` calls `POST /model/session/reset` on every page load/refresh. This ensures the evaluator must explicitly demonstrate the security gate (`Verify` → `Load`) instead of opening an already-unlocked app.
- **Registration vs. Verification vs. Loading:**
  - **Registration** (setup step): Writes the trusted SHA-256 hash into `ModelRegistry.sol` on Ganache.
  - **Verification** (`POST /model/verify`): Reads bounded artifact bytes from disk (`MAX_ARTIFACT_SIZE_BYTES`), computes the SHA-256 over the snapshot, and checks it equals the on-chain hash (`VERIFIED` or `HASH_MISMATCH`). Does **not** load the model into RAM.
  - **Loading** (`POST /model/load`): Reads the verified `.joblib` artifact into a bounded exact-byte in-memory snapshot, re-hashes the exact bytes to confirm integrity against `ModelRegistry.sol` (Phase 7D.13 TOCTOU fix), and deserializes via `joblib.load(io.BytesIO(snapshot))` under `lifecycle_lock` so `/predict` and `/predict/hierarchical` can execute. If an integrity mismatch occurs during load, the engine fails closed, unloads any active models, and logs `MODEL_LOAD_BLOCKED`.

---

## 3. Global Interface Components

Visible across every workspace in `frontend/src/App.jsx`:

### 3.1 Application Header (`Header.jsx`)
- **Component Name:** Application Header (`Blockchain-Backed IoT Intrusion Detection` / `SOC Console`)
- **What It Is:** Top status bar showing active model identity, live system telemetry pills, and global refresh control.
- **Purpose:** Lets the operator see at a glance whether the model is verified, whether Ganache is connected, and whether the engine is loaded in memory.
- **Displayed Information:** Title, `SOC Console` tag, `Active Model: iot-ids-rf:v1.0.0`, Verification badge (`UNVERIFIED` / `VERIFIED` / `HASH_MISMATCH` / `BLOCKCHAIN_UNAVAILABLE`), `Blockchain: CONNECTED/DISCONNECTED`, `Model: LOADED/UNLOADED`, `Refresh` button.
- **Data Source:** `GET /health` and `GET /model/status?target=stage1`.
- **User Interaction:** Click `Refresh` to re-query backend, blockchain, and model status.
- **Internal Working:** `loadAll()` in `App.jsx` calls `api.getHealth()`, `api.getModelStatus('stage1')`, `api.getModelStatus('stage2')`, `loadAnalytics()`, and `loadAuditEvents()`.
- **Backend Connection:** `GET /health`, `GET /model/status`.
- **Output:** Updates header badges and active workspace state.
- **Example:** On initial load, header displays `UNVERIFIED`, `Blockchain: CONNECTED`, `Model: UNLOADED`.
- **Dependencies:** FastAPI backend running on `127.0.0.1:8000`.
- **Source Code Reference:** `frontend/src/components/Header.jsx`, `frontend/src/App.jsx`.

### 3.2 Navigation Bar (`Navigation.jsx`)
- **Component Name:** Main Navigation (`Security Solution`, `Model Security`, `Intrusion Detection`, `Dashboard`, `Security Testing`, `Audit Log`, `Research Results`)
- **What It Is:** Single-row 7-tab workspace switcher (`role="tablist"`).
- **Purpose:** Switches between operational workspaces without reloading the browser or resetting model authorization.
- **Displayed Information:** 7 tab buttons with SVG line icons (`Icon.jsx`) and active highlight.
- **Data Source:** Static `CONSOLE_TABS` array in `Navigation.jsx` + `activeTab` state in `App.jsx`.
- **User Interaction:** Click or keyboard-Tab + Enter to switch workspace.
- **Internal Working:** Updates `activeTab` in `App.jsx`; all 7 workspace containers stay mounted (`display: block` vs `none`) so SPA tab switching preserves loaded models and workspace state.
- **Backend Connection:** None (pure client-side state).
- **Output:** Displays selected workspace.
- **Example:** Clicking `Intrusion Detection` opens the dataset workbench without triggering `POST /model/session/reset`.
- **Dependencies:** None.
- **Source Code Reference:** `frontend/src/components/Navigation.jsx`, `frontend/src/components/Icon.jsx`.

### 3.3 Global Alerts & Session Reset (`App.jsx`, `AlertBanner.jsx`)
- **Backend Connection Alert:** Shown when `api.resetModelSession()` or `loadAll()` fails to reach `http://127.0.0.1:8000`.
- **Browser Refresh Behavior:** Reloading `http://localhost:5173/` triggers `useEffect` → `POST /model/session/reset` → unloads both models from backend RAM, logs `SESSION_RESET` to SQLite, and returns UI to `UNVERIFIED / UNLOADED`.

---

## 4. Security Solution — Every Component Explained

![Security Solution Initial Unverified State](application_walkthrough/01_security_solution_unverified.png)
![Security Solution Loaded and Active](application_walkthrough/02_security_solution_loaded.png)

### 4.1 Fail-Closed Gate Alert
- **Component Name:** `Fail-Closed Gate Active` banner
- **What It Is:** Red alert box displayed whenever `!isModelLoaded || !isVerified`.
- **Purpose:** Explains why Intrusion Detection is locked until verification and loading complete.
- **Displayed Information:** *"Models are unverified or unloaded. Verify against ModelRegistry.sol and load before running inference."*
- **Data Source:** `modelStatus.verification_status` and `isModelLoaded` in `App.jsx`.
- **User Interaction:** Read-only warning; disappears once Stage 1 is verified and loaded.
- **Internal Working:** Conditional render `isFailClosed && (...)`.
- **Backend Connection:** Driven by `GET /model/status`.
- **Output:** Automatically clears when model becomes `VERIFIED` and `LOADED`.
- **Example:** Visible on initial startup (`01_security_solution_unverified.png`), gone after loading (`02_security_solution_loaded.png`).
- **Dependencies:** None.
- **Source Code Reference:** `frontend/src/components/SecuritySolutionOverview.jsx`.

### 4.2 5-Box Pipeline Posture Bar (`pipeline-tracker`)
- **Component Name:** Pipeline Posture Bar (`[1] MODEL PROVENANCE` through `[5] OPERATIONAL AUDIT`)
- **What It Is:** 5-step horizontal status summary.
- **Purpose:** Shows real-time state across the entire system pipeline in one strip.
- **Displayed Information:** `[1] MODEL PROVENANCE` (`UNVERIFIED` / `VERIFIED (UNLOADED)` / `LOADED & ACTIVE`), `[2] INTRUSION DETECTION` (`LOCKED` / `READY IN WORKBENCH`), `[3] LATEST INFERENCE`, `[4] OPERATOR ADVISORY`, `[5] OPERATIONAL AUDIT` (`0 PER-FLOW EVM QUERIES`).
- **Data Source:** `modelStatus`, `isModelLoaded`, `predictionResult`.
- **User Interaction:** Read-only telemetry.
- **Internal Working:** Derives labels reactively from props.
- **Backend Connection:** Indirect via `App.jsx` state.
- **Output:** Updates immediately after Verify, Load, or Predict.
- **Example:** After verifying & loading Stage 1, box `[1]` turns green `LOADED & ACTIVE` and box `[2]` turns blue `READY IN WORKBENCH`.
- **Dependencies:** None.
- **Source Code Reference:** `frontend/src/components/SecuritySolutionOverview.jsx`.

### 4.3 Stage Target Selector & Artifact Metadata Grid
- **Component Name:** `Stage 1: Binary IDS (iot-ids-rf)` / `Stage 2: Multiclass (iot-ids-attack-classifier)` toggle + `Artifact Metadata` card
- **What It Is:** Stage switcher and metadata table for the selected model.
- **Purpose:** Allows independent inspection, verification, and loading of Stage 1 and Stage 2.
- **Displayed Information:** Model ID, Version (`v1.0.0`), Algorithm (`RandomForestClassifier`), Artifact Path, Artifact Size (`6,319,677 bytes` for Stage 1; `19,376,646 bytes` for Stage 2), Execution Plane (`UNLOADED (Locked Fail-Closed)` or `LOADED (Active Memory)`).
- **Data Source:** `GET /model/status?target=stage1` and `?target=stage2`.
- **User Interaction:** Click either stage button to inspect/verify/load that stage.
- **Internal Working:** Switches `selectedStage` (`'stage1'` | `'stage2'`); `localVerifyResults` is keyed per stage so async verification responses never leak across stages.
- **Backend Connection:** `GET /model/status?target=...`.
- **Output:** Displays stage-specific metadata and gate status.
- **Example:** Selecting Stage 2 displays `iot-ids-attack-classifier`, `ml/artifacts/attack_classifier.joblib`, `19,376,646 bytes`.
- **Dependencies:** None.
- **Source Code Reference:** `frontend/src/components/SecuritySolutionOverview.jsx`.

### 4.4 `VERIFY AUTHORIZED MODEL` and `LOAD MODEL` Buttons + Decision Panel + SHA-256 Digest Comparison + 7-Stage Gate Lifecycle
- **Component Name:** `VERIFY AUTHORIZED MODEL`, `LOAD MODEL`, Decision Panel, `SHA-256 Digest Comparison`, `7-Stage Gate Lifecycle`
- **What It Is:** The explicit two-step cryptographic authorization and loading gate.
- **Purpose:** Enforces pre-load hash verification before `joblib.load()` is permitted.
- **Displayed Information:** Button states, causal decision verdict (`UNVERIFIED` / `VERIFIED` / `HASH_MISMATCH` / `NOT_REGISTERED` / `BLOCKCHAIN_UNAVAILABLE`), Observed Disk SHA-256 vs. On-Chain Registered SHA-256 (`Short Form` / `Full 64-Hex` toggle), and 7 gate stages (`1. Artifact` → `7. IDS State`).
- **Data Source:** `POST /model/verify?target=...` and `POST /model/load?target=...`.
- **User Interaction:** Click `VERIFY AUTHORIZED MODEL` first; once `VERIFIED`, `LOAD MODEL` unlocks. Click `LOAD MODEL` to load into RAM.
- **Internal Working:**
  - `VERIFY AUTHORIZED MODEL` → `VerificationService.verify_model()` streams the `.joblib` file in 64 KB chunks to compute SHA-256, calls `ModelRegistry.sol` on Ganache, compares hashes, logs `MODEL_VERIFICATION` (or `MODEL_VERIFICATION_FAILURE`) to SQLite, and sets `verification_status = "VERIFIED"` without loading RAM.
  - `LOAD MODEL` → `ModelService.load_model()` checks `verification_status == "VERIFIED"`, runs `joblib.load()`, logs `MODEL_LOAD` to SQLite, and sets `is_loaded = True`.
- **Backend Connection:** `POST /model/verify`, `POST /model/load` (`backend/main.py`, `VerificationService`, `ModelService`).
- **Output:** `UNVERIFIED / UNLOADED` → `VERIFIED / UNLOADED` → `MODEL LOADED & ACTIVE`.
- **Example:** Verifying Stage 1 confirms `dc5e1688...a252e7c5 == dc5e1688...a252e7c5`; loading Stage 1 unlocks `LOAD MODEL` → `MODEL LOADED & ACTIVE`.
- **Dependencies:** `LOAD MODEL` requires prior `VERIFIED` state.
- **Source Code Reference:** `frontend/src/components/SecuritySolutionOverview.jsx`, `backend/services/verification_service.py`, `backend/services/model_service.py`.

### 4.5 Workspace Shortcuts
- **Component Name:** `Workspace Shortcuts` card
- **What It Is:** Compact row of 5 navigation shortcut buttons (`Intrusion Detection`, `Model Security`, `Security Testing`, `Audit Log`, `Research Results`).
- **Purpose:** Quick-jump from the Security Solution gate to any operational workspace.
- **Source Code Reference:** `frontend/src/components/SecuritySolutionOverview.jsx`.

---

## 5. Dashboard — Every Component Explained

![Dashboard Workspace](application_walkthrough/03_dashboard.png)

### 5.1 System Status Grid (4 Cards)
- **Component Name:** `Application Service`, `Blockchain Registry`, `Model Provenance Gate`, `Active Detector`
- **What It Is:** 4-card operational readiness strip.
- **Displayed Information:** FastAPI (`RUNNING` at `127.0.0.1:8000`), Blockchain (`CONNECTED` to `ModelRegistry.sol`), Gate (`UNVERIFIED`/`VERIFIED` + `LOADED`/`UNLOADED`), Detector (`iot-ids-rf:v1.0.0`, `RandomForestClassifier`).
- **Data Source:** `GET /health` and `GET /model/status?target=stage1`.
- **Source Code Reference:** `frontend/src/components/Dashboard.jsx`.

### 5.2 Detection & Verification Summary (5 Metric Boxes)
- **Component Name:** `Detection & Verification Summary` (`Operational Audit History`)
- **What It Is:** Authoritative full-history operational counters fetched from `GET /audit/summary` (`AuditService.get_summary()` in SQLite), not just the 10-row paginated `auditEvents` slice (Phase 7D.14 Finding F fix).
- **Metrics Explained:**
  1. **Total Predictions:** Count of all stored `PREDICTION` events in `security_events` (excludes `ADVISORY_RECOMMENDATION` to prevent double-counting).
  2. **Benign Flows:** Count of stored `PREDICTION` events where Stage 1 predicted `Benign` / `Normal` / `0`.
  3. **Attack Detections:** Count of stored `PREDICTION` events where Stage 1 predicted `Attack` / `1` or a Stage 2 attack category.
  4. **Provenance Checks:** Count of `MODEL_VERIFICATION` + `MODEL_VERIFICATION_FAILURE` events (`passed / failed`).
  5. **Total Audit Events:** `total_events` from SQLite `SELECT COUNT(*) FROM security_events`.
- **Note:** SQLite `backend/data/audit.db` persists across browser refreshes and server restarts; all counts reflect **dataset-derived application activity** stored in SQLite, not live physical network traffic.
- **Source Code Reference:** `frontend/src/components/Dashboard.jsx`, `backend/services/audit_service.py` (`get_summary`), `backend/main.py` (`GET /audit/summary`).

### 5.3 Session Analytics & Audit Distribution (`AnalyticsSection.jsx`)
- **Component Name:** `Session Analytics & Audit Distribution`
- **What It Is:** Bounded-window operational analytics panel (`api.getAllAuditEvents(500)` paginating up to `2,000` events from `GET /audit/events`), displaying `<X> of <Y> Events Loaded` (and explicitly flagging `Bounded Window` if total SQLite events exceed `2,000`) plus a `Refresh Analytics` button.
- **Summary Cards (6):** `Total Predictions`, `Attack Detections`, `Benign Classifications`, `Verification Attempts`, `Observed Mean Latency` (ms, calculated strictly from `PREDICTION` events with positive `inference_latency_ms`), `Loaded Audit Events`.
- **Charts (4):**
  1. **Prediction Distribution:** Proportional stacked bar (`Attack %` vs `Benign %` vs `Other %`) + Stage 2 Attack Categories tags (`DoS`, `Fuzzers`, `Exploits`, etc.). Ground-truth labels are quarantined and never used here.
  2. **Verification Outcomes:** Horizontal progress bars per status (`VERIFIED`, `HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `FILE_NOT_FOUND`, `SYSTEM_ERROR`) where `successCount + failureCount === total`.
  3. **Observed Prediction Latency:** Sample count `n`, Mean, Median, Min, Max (ms) + visual range track showing median position. Strictly excludes verification latency.
  4. **Audit-Event Distribution:** Sorted horizontal bars showing count & percentage of every `event_type` in the loaded audit records.
- **Practical Example:** After verifying/loading Stage 1 & Stage 2, running a Benign prediction (`#000018`) and an Attack prediction (`#047912`), and running a Replacement Test, `Verification Attempts`, `Total Predictions`, `Attack Detections`, `Benign Classifications`, `Stage 2 Attack Categories`, and `Audit-Event Distribution` all increment deterministically on refresh.
- **Source Code Reference:** `frontend/src/components/AnalyticsSection.jsx`, `frontend/src/utils/analytics.js`, `frontend/src/api/client.js`.

### 5.4 Recent Security Events Table & Shortcuts
- **Component Name:** `Recent Security Events` + `Full Audit Log` button + bottom shortcut buttons
- **What It Is:** 6-row table (`Time (UTC)`, `Event`, `Status`, `Target Model`, `Outcome`) formatted via `formatEventDetails()` without raw JSON overflow.
- **Source Code Reference:** `frontend/src/components/Dashboard.jsx`.

---

## 6. Intrusion Detection — Every Component Explained

![Intrusion Detection Benign Flow](application_walkthrough/04_intrusion_detection_benign.png)
![Intrusion Detection Malicious Hierarchical Flow](application_walkthrough/05_intrusion_detection_attack.png)

### 6.1 Engine Readiness Badge & Locked Warning
- **Component Name:** `ENGINE READY` / `ENGINE LOCKED` badge + `MODEL NOT AUTHORIZED` banner
- **What It Is:** Visual indicator of whether Stage 1 is loaded in backend memory.
- **Backend Connection:** Controlled by `isModelLoaded` from `GET /model/status`. If locked, clicking `ANALYZE NETWORK FLOW` returns `HTTP 503` (`Inference Blocked (HTTP 503): Fail-closed verification gate active. Model is unverified or unloaded.`).
- **Source Code Reference:** `frontend/src/components/IntrusionDetection.jsx`.

### 6.2 Dataset Information & Evaluation Scope Banner
- **Component Name:** `dataset-info-panel` & `eval-scope-notice`
- **Displayed Information:** `UNSW-NB15 Testing Set`, `175,341` records (`Benign: 56,000 | Attack: 119,341`), canonical CSV SHA-256 (`bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa`), and evaluation scope notice distinguishing interactive single-record demos from full 175,341-record offline benchmarking.
- **Data Source:** `GET /dataset/info` (`DatasetService`).

### 6.3 Authentic UNSW-NB15 Record Browser, Filters, Random Picker & Pagination
- **Components:** `Authentic UNSW-NB15 Records` / `Custom Flow JSON` toggle, Protocol/Service/State dropdowns, Search by Record ID (`search-input`), `Pick Random Flow` (`GET /dataset/random`), `Reset Filters`, paginated 25-row table (`GET /dataset/records`), accessible record dropdown (`preset-dropdown`), and Page navigation + `Go` page jump.
- **Quarantine Rule:** Pre-inference filters intentionally **exclude** `label` and `attack_cat` so the operator cannot filter by ground truth before prediction.

### 6.4 Selected Flow Summary & 42-Feature Input Schema
- **Component Name:** `Selected Flow Summary` + `Inspect All 42 Features` expandable table
- **Excluded Fields:** `id` (record identifier), `attack_cat`, and `label` (ground truth) are stripped before sending `features` to `/predict/hierarchical`.

| # | Feature | What It Represents in a Flow | Sample (Record #1) |
| :---: | :--- | :--- | :--- |
| 1 | `dur` | Flow duration (seconds) | `0.121478` |
| 2 | `proto` | Transport protocol | `tcp` |
| 3 | `service` | Application service (`http`, `dns`, `-`) | `-` |
| 4 | `state` | Connection state (`FIN`, `INT`, `CON`) | `FIN` |
| 5 | `spkts` | Source-to-destination packet count | `6` |
| 6 | `dpkts` | Destination-to-source packet count | `4` |
| 7 | `sbytes` | Source-to-destination bytes | `258` |
| 8 | `dbytes` | Destination-to-source bytes | `172` |
| 9 | `rate` | Packets per second | `74.08749` |
| 10 | `sttl` | Source-to-destination TTL | `252` |
| 11 | `dttl` | Destination-to-source TTL | `254` |
| 12 | `sload` | Source bits per second | `14158.94238` |
| 13 | `dload` | Destination bits per second | `8495.365234` |
| 14 | `sloss` | Source packets retransmitted/dropped | `0` |
| 15 | `dloss` | Destination packets retransmitted/dropped | `0` |
| 16 | `sinpkt` | Source inter-packet arrival time (ms) | `24.2956` |
| 17 | `dinpkt` | Destination inter-packet arrival time (ms) | `8.375` |
| 18 | `sjit` | Source jitter (ms) | `30.177547` |
| 19 | `djit` | Destination jitter (ms) | `11.830604` |
| 20 | `swin` | Source TCP window advertisement | `255` |
| 21 | `stcpb` | Source TCP base sequence number | `621772692` |
| 22 | `dtcpb` | Destination TCP base sequence number | `2202533631` |
| 23 | `dwin` | Destination TCP window advertisement | `255` |
| 24 | `tcprtt` | TCP connection setup round-trip time | `0.0` |
| 25 | `synack` | Time between SYN and SYN-ACK | `0.0` |
| 26 | `ackdat` | Time between SYN-ACK and ACK | `0.0` |
| 27 | `smean` | Mean packet size transmitted by source | `43` |
| 28 | `dmean` | Mean packet size transmitted by dest | `43` |
| 29 | `trans_depth` | HTTP pipelined transaction depth | `0` |
| 30 | `response_body_len` | HTTP uncompressed response body bytes | `0` |
| 31 | `ct_srv_src` | Connections with same service & src (last 100) | `1` |
| 32 | `ct_state_ttl` | Connections sharing state & TTL range | `0` |
| 33 | `ct_dst_ltm` | Connections to same dest IP (last 100) | `1` |
| 34 | `ct_src_dport_ltm` | Connections with same src IP & dst port | `1` |
| 35 | `ct_dst_sport_ltm` | Connections with same dst IP & src port | `1` |
| 36 | `ct_dst_src_ltm` | Connections between same src & dst pair | `1` |
| 37 | `is_ftp_login` | FTP session accessed with user/pass (`1`/`0`) | `0` |
| 38 | `ct_ftp_cmd` | Number of FTP commands in session | `0` |
| 39 | `ct_flw_http_mthd` | Count of HTTP methods (GET/POST) | `0` |
| 40 | `ct_src_ltm` | Connections from same src IP (last 100) | `1` |
| 41 | `ct_srv_dst` | Connections with same service & dst IP | `1` |
| 42 | `is_sm_ips_ports` | Source & dest IPs and ports equal (`1`/`0`) | `0` |

### 6.5 `ANALYZE NETWORK FLOW` Execution Trace & Real Observed Cases
When clicked: `IntrusionDetection` → `App.jsx handlePredict()` → `POST /predict/hierarchical` → `HierarchicalService.predict()` checks Stage 1 & Stage 2 loaded/verified → runs Stage 1 RF → conditionally runs Stage 2 RF if Attack → attaches `get_response_recommendation()` → logs `PREDICTION` + `ADVISORY_RECOMMENDATION` to SQLite (`0` blockchain calls) → renders Stage 1, Stage 2, Advisory, and Ground Truth. Whenever the user selects a different record, edits Custom JSON, resets the session, or triggers a Security Testing tamper/restore operation, `App.jsx` immediately clears any prior `predictionResult` and increments its monotonic request/input/authorization guards so stale predictions or delayed in-flight responses can never appear for the wrong flow (Phase 7D.14).

- **CASE A — Benign Traffic (Live Observed `Record #000018`):**
  - Input: `TCP`, `http`, `FIN`, `0.3936s`, `18` pkts, `1,956` B.
  - Stage 1: `BENIGN / Normal Flow` (`57.0%` confidence, `✓ VERIFIED`).
  - Stage 2: `Bypassed (Stage 1 classified flow as Benign)`.
  - Advisory: `Normal` (Severity: `Informational`, Priority: `Low`).
  - Ground Truth: `Normal (Label 0)`. Audit log adds `PREDICTION` (`Normal`) + `ADVISORY_RECOMMENDATION` (`Normal`).
- **CASE B — Malicious Traffic With Correct Stage 2 Category (Live Observed `Record #048933`):**
  - Input: `TCP`, `http`, `FIN`, `0.5060s`, `38` pkts, `26,996` B.
  - Stage 1: `ATTACK / Malicious Flow` (`100.0%` confidence).
  - Stage 2: Executed (`Gated strictly on Stage 1 Attack`), predicted **`Exploits`** (`89.9%` confidence).
  - Advisory: `SECURITY ADVISORY: Exploits` (Severity: `High`, Priority: `High`; operator review recommended).
  - Ground Truth: **`Exploits (Label 1)`** — exact match across both Stage 1 and Stage 2.
- **CASE C — Malicious Traffic & Stage 2 Category Confusion (Live Observed `Record #047912`):**
  - Input: `DDP`, `-`, `INT`, `0.000009s (<10µs)`, `2` pkts, `200` B.
  - Stage 1: `ATTACK / Malicious Flow` (`98.9%` confidence).
  - Stage 2: Executed (`Gated strictly on Stage 1 Attack`), predicted **`DoS`** (`44.0%` confidence).
  - Advisory: `SECURITY ADVISORY: DoS` (Severity: `High`, Priority: `High`; recommends rate limiting/connection throttling inspection with human approval).
  - Ground Truth: **`Backdoor (Label 1)`**. Stage 1 correctly flagged Attack, while Stage 2 predicted `DoS` instead of `Backdoor` — illustrating why automated firewall blocking is disabled and human review is required.
- **CASE D — Binary-Only Operation & Strict Fallback:**
  - If Stage 1 is `VERIFIED` & loaded and Stage 2 is simply `UNVERIFIED`/`UNLOADED`, `/predict/hierarchical` returns `HTTP 503`. `App.jsx`'s strict allowlist permits fallback to `/predict` and displays **`Binary-Only Mode (Stage 1 Only)`** (`data-testid="binary-only-notice"`). Legitimate binary-only predictions persist across `Refresh` and workspace navigation.
  - Fallback is **strictly blocked** on `HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `FILE_NOT_FOUND`, `HTTP 400`, `HTTP 422`, `HTTP 500`, network errors, or unknown payloads.
- **CASE E — Unauthorized Inference:**
  - Before Verify + Load, both `/predict/hierarchical` and `/predict` return `HTTP 503` fail-closed (`Inference Blocked (HTTP 503): Fail-closed verification gate active. Model is unverified or unloaded.`).

---

## 7. Model Security — Every Component Explained

![Model Security Workspace](application_walkthrough/06_model_security.png)

- **Difference from Security Solution:** `Security Solution` is the concise posture & workflow gate; `Model Security` is the full **forensic provenance ledger** showing on-chain contract metadata, timestamps, registrant wallet, and copyable 64-hex digests.
- **Components (`ModelSecurity.jsx`):**
  - **Stage 1 / Stage 2 Toggle:** Switches between `iot-ids-rf` (`6,319,677 bytes`, `ml/artifacts/ids_model.joblib`, `dc5e1688...a252e7c5`) and `iot-ids-attack-classifier` (`19,376,646 bytes`, `ml/artifacts/attack_classifier.joblib`, `596b98ce...07703208`).
  - **Provenance Metadata Grid:** Displays Model ID, Version (`v1.0.0`), Algorithm, Artifact Size (from filesystem), Binary Path, Registry Contract (`0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab`), Registrant Address (`0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1` — Ganache Account #0), and UTC Registration Timestamp, with **Copy** buttons (`Icon` copy).
  - **Operational State Box:** Shows `Cryptographic Verification`, `Engine Memory State`, and `Inference Gate`.
  - **SHA-256 Digest Comparison:** Compares `Local Disk Artifact SHA-256` vs `Blockchain Registered SHA-256` (`Short Form` / `Full 64-Hex` toggle + copy buttons) and displays verification latency (ms).
  - **Actions:** `VERIFY MODEL` (`POST /model/verify?target=...`) and `LOAD MODEL` (`POST /model/load?target=...`).

---

## 8. Security Testing — Every Component Explained

![Security Testing Tamper Alert](application_walkthrough/phase7d16/09_stage1_replacement.png)

All tests operate on **ephemeral temporary copies** (`tempfile`), leaving `ml/artifacts/*.joblib` untouched, and clearly distinguish **scenario execution success**, **observed verification status**, **actual loading outcome**, **current inference eligibility**, and **actual HTTP response (if executed)** (Phase 7D.15).

1. **Stage 1 Replacement Test (`Run Replacement Test` → `POST /demo/model-replacement`):**
   - **Action & Internal Work:** Copies `ids_model.joblib` to a temp buffer, flips a byte at offset `500`, computes SHA-256 (`a7fc43063d36f359bc6c4f14a98bf233d3a1bdebbc2d7a98e1e67a872624cf65`), compares against on-chain `dc5e1688...a252e7c5`, unloads both models from RAM, clears any stale `predictionResult` in the frontend immediately via request epoch invalidation, and logs `MODEL_REPLACEMENT_DETECTED` + `MODEL_VERIFICATION_FAILURE`.
   - **Observed Result:** Negative Test Passed — `Status: HASH_MISMATCH`, `Model Loading: BLOCKED (Verification Gate)`, `Inference Eligibility: BLOCKED (HTTP 503 expected)`.
2. **Stage 2 Replacement Test (`Test Stage 2 Replacement` → `POST /security/test-scenario` with `tampered_stage2`):**
   - **Action & Internal Work:** Mutates an ephemeral copy of `attack_classifier.joblib`, detects `HASH_MISMATCH` against Stage 2's on-chain hash (`596b98ce...`), revokes Stage 2 authorization, unloads Stage 2, and updates `SecurityTesting.jsx` evidence panels.
   - **Note:** Under the current API boundary, Stage 1 binary readiness remains independent if Stage 1 is unaffected, while hierarchical `/predict/hierarchical` is blocked until Stage 2 is restored and verified.
3. **Missing Artifact Test (`Test Missing Artifact` → `POST /security/test-scenario` with `missing_artifact`):**
   - **Action & Internal Work:** Points verification to a nonexistent path, observes `FILE_NOT_FOUND`, unloads models, and logs `MODEL_VERIFICATION_FAILURE`.
4. **Unregistered Version Test (`Test Unregistered (v9.9.9)` → `POST /demo/unregistered-version`):**
   - **Action & Internal Work:** Queries `ModelRegistry.sol` for `iot-ids-rf:v9.9.9`, receives `NOT_REGISTERED`, unloads models, and logs `MODEL_VERIFICATION_FAILURE`.
5. **Restore Canonical Model (`Restore Canonical Model` → `POST /demo/model-replacement/reset`):**
   - **Action & Internal Work:** Purges ephemeral copy, confirms canonical disk SHA-256 matches `dc5e1688...` and `596b98ce...`, resets models to `UNVERIFIED / UNLOADED`, clears stale prediction state, and logs `MODEL_RESTORED` (`CANONICAL_RESTORED`). Operator must explicitly Verify and Load again before inference.

---

## 9. Audit Log — Every Component Explained

![Audit Log and Inspect Modal](application_walkthrough/08_audit_log_inspect.png)

- **Components (`AuditLog.jsx`):** Header + `Refresh` button, `Filter events by type` dropdown, 8-column UTC table (`Timestamp (UTC)`, `Event ID`, `Event Type`, `Status`, `Model`, `Outcome / Action`, `Latency`, `Inspect`), Pagination bar (`Total Logged Events`, `Previous`/`Next`), SQLite storage boundary notice, and `Security Event Details` modal (`Structured Details` + `Raw JSON` toggle).
- **All 10 Supported Audit Event Types (Verified in `backend/data/audit.db`):**
  1. `MODEL_VERIFICATION` — Successful SHA-256 vs. `ModelRegistry.sol` check.
  2. `MODEL_VERIFICATION_FAILURE` — Failed check (`HASH_MISMATCH`, `NOT_REGISTERED`, `BLOCKCHAIN_UNAVAILABLE`, `FILE_NOT_FOUND`).
  3. `MODEL_LOAD` — `joblib.load()` succeeded into server RAM.
  4. `MODEL_LOAD_BLOCKED` — Load or inference rejected by fail-closed gate.
  5. `PREDICTION` — Completed Stage 1 / Hierarchical inference (`inference_latency_ms` recorded).
  6. `ADVISORY_RECOMMENDATION` — Deterministic operator guidance attached to a prediction.
  7. `MODEL_REPLACEMENT_DETECTED` — Controlled tampering simulation detected `HASH_MISMATCH`.
  8. `MODEL_RESTORED` — Canonical model restored on disk (`UNVERIFIED / UNLOADED`).
  9. `SESSION_RESET` — Browser load/refresh reset models via `POST /model/session/reset`.
  10. `SYSTEM_ERROR` — Unexpected backend exception.
- **Example Real Audit Record (from `backend/data/audit.db`):**
  - `event_type`: `ADVISORY_RECOMMENDATION`, `timestamp`: `2026-12-06T07:38:22.508725+00:00`, `model_id`: `iot-ids-attack-classifier`, `verification_status`: `VERIFIED`, `prediction`: `Fuzzers`, `status`: `SUCCESS`, `details`: `{"prediction_event_id": "cc402adf-b014-4ba0-9e03-01d1e5685ca0", "category": "Fuzzers", "severity": "Medium", ...}`.
- **Storage Boundary:** Records live locally in SQLite (`backend/data/audit.db`). They are **not** stored on the blockchain, and raw 42-feature vectors are never persisted.

---

## 10. Research Results — Every Component Explained

![Research Results Workspace](application_walkthrough/09_research_results.png)

- **Purpose:** Presents fixed offline scientific benchmark evaluations on the full `175,341`-record UNSW-NB15 testing set (distinct from Dashboard live session analytics).
- **Stage 1 Binary IDS (`iot-ids-rf`, `ids_model.joblib`):** Accuracy `90.30%`, Precision `98.78%`, Recall `86.82%`, F1 `92.41%`, Specificity `97.71%`, FPR `2.29%`, ROC-AUC `98.60%` (higher is better for all except FPR, where lower is better).
- **Stage 2 Multiclass Classifier (`iot-ids-attack-classifier`, `attack_classifier.joblib`):** Standalone Accuracy `76.18%`, Standalone Weighted F1 `77.50%`, Oracle Attack Macro F1 `53.06%`, Oracle Balanced Accuracy `53.41%`, **Hierarchical Routed Macro F1 `51.43%`**, **Hierarchical Balanced Accuracy `51.20%`**, 9 categories, class imbalance up to `428.89:1`, minority sensitivity (`Analysis: 2.95%`, `Worms: 15.38%`).
- **Provenance & Latency Profiling:** SHA-256 Hashing `5.65 ms` ($N=30$), Pre-Load Verification Gate `20.31 ms` ($N=30$, local Ganache/EVM), Hierarchical Inference `32.06 ms` ($N=100$, Stage 1 alone `21.04 ms`, Stage 2 alone `23.09 ms`), Per-Flow On-Chain Queries `0`.
- **Cascade Error Analysis & Fuzzers Bottleneck:** Of `175,341` test flows, Stage 1 predicts `70,448` Benign and routes `104,893` predicted Attacks (`103,611` true attacks + `1,282` benign false positives) to Stage 2. Stage 2 correctly categorizes `76,870` of `103,611` attacks (`26,741` category confusions). Stage 1 routed only `4,664` of `18,184` Fuzzer flows (`25.65%`), leaving `13,520` Fuzzers as Stage 1 false negatives (`85.95%` of all Stage 1 false negatives; E2E Fuzzer recall `14.83%`).

---

## 11. Interconnection Between Workspaces

```text
[Security Solution / Model Security]
   Verify & Load ──> updates Header + Model Security + Dashboard + Audit Log
                 ──> unlocks Intrusion Detection
         │
         ▼
[Intrusion Detection]
   Analyze Flow ──> runs Stage 1 (+ Stage 2) + Advisory
                ──> writes PREDICTION + ADVISORY_RECOMMENDATION to SQLite
                ──> updates Dashboard (Summary + Analytics + Recent Events) & Audit Log
         │
         ▼
[Security Testing]
   Replacement / Unregistered Test ──> unloads models in RAM + locks Intrusion Detection
                                   ──> updates Header, Security Solution, Model Security, Audit Log
   Restore Canonical Model         ──> resets to UNVERIFIED / UNLOADED (must re-verify & re-load)
```

---

## 12. Frontend-to-Backend Execution Map

| Workspace | User Action | Component | API Endpoint | Backend Service | Data Source | Blockchain? | SQLite? |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| Global | Open / Refresh | `App.jsx` | `POST /model/session/reset` | `ModelService`, `AuditService` | Memory + SQLite | No | Write |
| Global | Status check | `Header.jsx` | `GET /health`, `GET /model/status` | `ModelService`, `BlockchainClient` | Memory + Disk | No | No |
| Security Solution / Model Security | Verify model | `SecuritySolutionOverview.jsx`, `ModelSecurity.jsx` | `POST /model/verify?target=...` | `VerificationService` | Disk `.joblib` + `ModelRegistry.sol` | **Read** | Write |
| Security Solution / Model Security | Load model | Same | `POST /model/load?target=...` | `ModelService` | Disk `.joblib` → RAM | No | Write |
| Intrusion Detection | Browse / Filter / Random | `IntrusionDetection.jsx` | `GET /dataset/info`, `/dataset/records`, `/dataset/random` | `DatasetService` | `UNSW_NB15_testing-set.csv` | No | No |
| Intrusion Detection | Analyze Flow | `IntrusionDetection.jsx` | `POST /predict/hierarchical` (or `/predict`) | `HierarchicalService` / `PredictionService` | Loaded RF models in RAM | **0 calls** | Write |
| Security Testing | Tamper / Unreg / Restore | `SecurityTesting.jsx` | `POST /demo/model-replacement`, `/security/test-scenario`, `/demo/unregistered-version`, `/demo/model-replacement/reset` | `VerificationService`, `ModelService` | Temp buffer / missing path + `ModelRegistry.sol` | **Read** | Write |
| Dashboard / Audit Log | Load summary / analytics / table | `Dashboard.jsx`, `AuditLog.jsx` | `GET /audit/summary`, `GET /audit/events` | `AuditService` | `backend/data/audit.db` | No | Read |
| Research Results | View benchmarks | `ResearchResults.jsx` | Static research metrics | N/A | Static benchmark tables | No | No |

---

## 13. Complete Application Workflow With Actual Examples

1. **Start & Inspect Initial State (`application_walkthrough/phase7d16/01_initial_locked_solution.png`):** Open `http://localhost:5173/`. Header shows `UNVERIFIED`, `Blockchain: CONNECTED`, `Model: UNLOADED (ENGINE LOCKED)`.
2. **Verify & Load Stage 1 + Stage 2 (`application_walkthrough/phase7d16/02_authorized_loaded_solution.png`):** On `Security Solution`, verify & load Stage 1 (`iot-ids-rf`) and Stage 2 (`iot-ids-attack-classifier`) -> header shows `(HIERARCHICAL READY)`.
3. **Inspect Dashboard (`application_walkthrough/phase7d16/03_dashboard_full_history.png`) & Model Security (`application_walkthrough/phase7d16/08_model_security.png`):** Dashboard shows complete SQLite `Operational Audit History` (`GET /audit/summary`) and bounded `2,000`-event analytics; Model Security shows contract, registrant, and 64-hex digests.
4. **Analyze Benign Flow (`Record #000018`, `application_walkthrough/phase7d16/04_benign_000018.png`):** Stage 1 `BENIGN / Normal Flow` (`57.0%`), Stage 2 `Bypassed`, Ground Truth `Normal (0)`.
5. **Select New Record Without Stale Prediction (`Record #048933`, `application_walkthrough/phase7d16/05_cleared_selection_048933.png`):** Selecting `#048933` immediately clears the prior benign result (`Record #048933 Not Yet Analyzed`), and `App.jsx` request/input/auth guards ignore delayed stale responses.
6. **Analyze Correct Attack Flow (`Record #048933`, `application_walkthrough/phase7d16/06_correct_attack_048933.png`):** Stage 1 `ATTACK / Malicious Flow` (`100.0%`), Stage 2 `Exploits` (`89.9%`), Ground Truth `Exploits (1)`.
7. **Analyze Misclassified Stage 2 Flow (`Record #047912`, `application_walkthrough/phase7d16/07_incorrect_stage2_047912.png`):** Stage 1 `ATTACK` (`98.9%`), Stage 2 `DoS` (`44.0%`), Ground Truth `Backdoor (1)`.
8. **Run All 5 Security Testing Controls (`application_walkthrough/phase7d16/09_stage1_replacement.png` – `13_unregistered_version.png`):** Stage 1 Replacement (`HASH_MISMATCH`), Stage 2 Replacement (`HASH_MISMATCH`, blocking hierarchical inference and automatic binary fallback), Missing Artifact (`FILE_NOT_FOUND`, no fake hash box), Unregistered Version (`NOT_REGISTERED`), and Restore Canonical Models (`UNVERIFIED / UNLOADED`).
9. **Inspect Audit Log (`application_walkthrough/phase7d16/14_audit_log_inspect.png`) & Research Results (`15_research_results.png`):** Inspect structured SQLite events and full `175,341`-flow offline benchmarks.

---

## 14. Practical Project Demonstration Guide (Faculty Viva Sequence)

For the full timed script and extended negative-test steps, see `reports/project_live_demo_guide.md`.

1. **Security Solution (1 min):** Point out initial `UNVERIFIED / UNLOADED` fail-closed state (`01_initial_locked_solution.png`). Explain why `LOAD MODEL` is disabled. Click `VERIFY AUTHORIZED MODEL` → `LOAD MODEL` for Stage 1 and Stage 2 (`02_authorized_loaded_solution.png`). *"Verification checks the disk SHA-256 against ModelRegistry.sol; loading re-hashes and deserializes the exact verified bytes."*
2. **Model Security (30 sec):** Show `Model Security` (`08_model_security.png`), toggle Stage 1 & Stage 2, toggle `Full 64-Hex`. *"Only 32-byte hashes and metadata live on-chain; the 24.5 MB model files stay off-chain."*
3. **Intrusion Detection — Benign & Attack (2 min):** Open `Intrusion Detection`, show `175,341` UNSW-NB15 records, run `Record #000018` (`04_benign_000018.png`), select `#048933` (`05_cleared_selection_048933.png` — prior prediction cleared), run `#048933` (`06_correct_attack_048933.png` — `Exploits` match), and run `#047912` (`07_incorrect_stage2_047912.png` — `DoS` vs `Backdoor`). *"Per-flow inference uses 0 blockchain queries and never auto-blocks traffic; human approval is required."*
4. **Dashboard & Audit Log (1 min):** Show `Dashboard` (`03_dashboard_full_history.png` — full SQLite `GET /audit/summary` + bounded `2,000`-event analytics) and `Audit Log` (`14_audit_log_inspect.png`). Click `Inspect` on an event.
5. **Security Testing (1 min):** Open `Security Testing`, run Stage 1 Replacement (`09_stage1_replacement.png`), Canonical Restoration (`10_canonical_restored.png`), Stage 2 Replacement (`11_stage2_replacement.png`), Missing Artifact (`12_missing_artifact.png`), and Unregistered Version (`13_unregistered_version.png`), then restore canonical models (`UNVERIFIED / UNLOADED`).
6. **Research Results (30 sec):** Open `Research Results` (`15_research_results.png`), highlight Stage 1 `90.30%` accuracy, Stage 2 `51.43%` routed Macro F1, `32.06 ms` hierarchical inference, and the `Fuzzers` cascade limitation.

---

## 15. Current Application Limitations

- Operational predictions run on the local UNSW-NB15 testing dataset (`175,341` records), not live physical NIC packet capture.
- Blockchain provenance runs on a local deterministic Ganache EVM (`127.0.0.1:8545`), not Ethereum mainnet.
- Operational audit logs are stored in local SQLite (`backend/data/audit.db`), not anchored on-chain.
- Security advisories are deterministic operator guidance only; automated firewall blocking is intentionally disabled.
- Hash verification proves binary correspondence with the registered artifact, not immunity to adversarial evasion or data poisoning.

---

## 16. Source Code References

- **Frontend:** `frontend/src/App.jsx`, `frontend/src/api/client.js`, `frontend/src/utils/analytics.js`, `frontend/src/components/{Header,Navigation,Icon,SecuritySolutionOverview,Dashboard,AnalyticsSection,IntrusionDetection,ModelSecurity,SecurityTesting,AuditLog,ResearchResults,AlertBanner}.jsx`
- **Backend:** `backend/main.py`, `backend/config.py`, `backend/schemas.py`, `backend/services/{verification_service,model_service,prediction_service,hierarchical_service,dataset_service,audit_service}.py`
- **Core & Blockchain:** `core/{hashing,provenance,blockchain,response_recommendations}.py`, `blockchain/contracts/ModelRegistry.sol`, `blockchain/scripts/{compile,deploy,register_model}.py`
