# Live Project Demonstration Guide

**Application URL:** `http://localhost:5173/`  
**Backend API:** `http://127.0.0.1:8000` | **Ganache EVM:** `http://127.0.0.1:8545`  

---

## 1. Pre-Demo Startup Checklist

1. Ganache running (`npx ganache --wallet.deterministic`), `ModelRegistry.sol` deployed, and **both** canonical models (Stage 1 `iot-ids-rf` and Stage 2 `iot-ids-attack-classifier`) registered on-chain via unified registration (`python -m blockchain.scripts.register_model --target all --rpc-url http://127.0.0.1:8545`) after any blockchain redeployment (`ModelRegistry.sol` stores SHA-256 hashes alongside registration metadata: model ID, version, registrant address, and timestamp).
2. FastAPI running (`.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`).
3. Vite running (`npm --prefix frontend run dev`).
4. Open `http://localhost:5173/` -> Confirm header shows `UNVERIFIED`, `Blockchain: CONNECTED`, `Model: UNLOADED (ENGINE LOCKED)`.
   - *Recovery if DISCONNECTED:* Check Ganache, re-run `blockchain/scripts/deploy.py --rpc http://127.0.0.1:8545`, re-register **both** Stage 1 and Stage 2 (`register_model.py`), and click `Refresh`.

---

## 2. Primary Demonstration Sequence (~7 Minutes)

| Step | Workspace | Control / Record | Expected / Observed Result | What to Explain Verbally |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Security Solution** | Initial state | `UNVERIFIED / UNLOADED (ENGINE LOCKED)`, `LOAD MODEL` disabled | *"Models start locked fail-closed on every session."* |
| **2** | **Security Solution** | Stage 1 -> `VERIFY AUTHORIZED MODEL` -> `LOAD MODEL` | `VERIFIED`, then `Model: LOADED (BINARY READY (S1))` | *"Verification checks disk SHA-256 against Ganache; loading validates an exact-byte snapshot in memory."* |
| **3** | **Security Solution** | Toggle `Stage 2` -> `VERIFY AUTHORIZED MODEL` -> `LOAD MODEL` | `Model: LOADED (HIERARCHICAL READY)` | *"Stage 2 is verified and loaded independently."* |
| **4** | **Model Security** | Toggle Stage 1 & Stage 2, `Full 64-Hex` | Contract address, registrant, timestamp, matching 64-hex digests | *"Hashes and registration metadata live on-chain; `.joblib` files stay off-chain."* |
| **5** | **Intrusion Detection** | Search `18`, select `#000018`, click `ANALYZE NETWORK FLOW` | **Observed:** `BENIGN / Normal Flow` (`~57.0%`), Stage 2 `Bypassed`, GT `Normal (0)` | *"Benign flows bypass Stage 2; 0 blockchain queries per flow."* |
| **6** | **Intrusion Detection** | Search `48933`, select `#048933` (do not analyze yet) | **Observed:** Previous result clears -> `Record #048933 Not Yet Analyzed` | *"UI prevents stale predictions from appearing next to a new record's ground truth."* |
| **7** | **Intrusion Detection** | Click `ANALYZE NETWORK FLOW` on `#048933` (Primary Attack Example) | **Observed:** `ATTACK / Malicious Flow` (`100.0%`), Stage 2 `Exploits` (`89.9%`), Advisory `High`, GT `Exploits (1)` | *"Primary successful attack classification with deterministic human-in-the-loop advisory."* |
| **8** | **Intrusion Detection** | *(Optional Limitation Example)* Search `47912`, select `#047912`, click `ANALYZE NETWORK FLOW` | **Observed:** `ATTACK` (`98.9%`), Stage 2 `DoS` (`44.0%`), GT `Backdoor (1)` | *"Transparently shows Stage 2 category confusion—why human approval is required."* |
| **9** | **Dashboard & Audit Log** | Open `Dashboard` -> `Audit Log` (`Inspect`) | **Observed:** `Operational Audit History` matches SQLite; raw 42 features absent in modal | *"Dashboard reads full SQLite history via `/audit/summary`."* |
| **10** | **Security Testing** | Click `Run Stage 1 Replacement` -> check `Intrusion Detection` -> observe locked banner (or click `ANALYZE NETWORK FLOW` / run `POST /predict/hierarchical` probe) | **Observed UI:** `HASH_MISMATCH`, `MODEL_LOAD_BLOCKED`, `ENGINE LOCKED (HASH_MISMATCH)` + `MODEL NOT AUTHORIZED` banner (`ANALYZE NETWORK FLOW` stays clickable as an intentional fail-closed demo trigger). **Observed HTTP Probe / Click:** Backend returns `HTTP 503`. | *"Tampered model is rejected fail-closed; backend `/predict*` enforces `HTTP 503` regardless of UI button state."* |
| **11** | **Security Testing** | Click `Restore Canonical Model` -> `Security Solution` -> Verify & Load **both** Stage 1 & Stage 2 | **Observed:** Restoration resets to `UNVERIFIED / UNLOADED`; fresh Verify & Load restores `HIERARCHICAL READY`. | *"Restoration never auto-authorizes; fresh Verify & Load of both models is required."* |
| **12** | **Intrusion Detection** | Re-run `ANALYZE NETWORK FLOW` on `#048933` after recovery | **Observed:** Authorized inference succeeds again (`ATTACK`, `Exploits` `89.9%`). | *"Confirms full operational recovery after security fault."* |
| **13** | **Research Results** | Open `Research Results` | **Observed:** `90.30%` Stage 1 Acc, `51.43%` Routed Macro F1, `Fuzzers` `14.83%` recall | *"Full 175,341-flow offline benchmark & cascade limitations."* |

---

## 3. Extended Scenarios (Optional Viva Follow-Ups)

- **Stage 2 Replacement (`Security Testing` -> `Run Stage 2 Replacement`):** Start from **authorized Stage 1 + Stage 2 (`HIERARCHICAL READY`)**. Shows `HASH_MISMATCH` on `iot-ids-attack-classifier`, header `LOADED (STAGE 2 FAULT)`, expected `HTTP 503` on `/predict/hierarchical`, and automatic binary fallback blocked. Restore canonical model and re-verify/load before continuing.
- **Missing Artifact (`Test Missing Artifact`):** Shows `FILE_NOT_FOUND` for Stage 1 with no fabricated digest comparison box.
- **Unregistered Version (`Test Unregistered (v9.9.9)`):** Queries `ModelRegistry.sol` and returns `NOT_REGISTERED`.
- **False Positive (`#000001`) & False Negative (`#048024`):** *Requires authorized models.* Verified in offline Python audit (`#000001`: Stage 1 `Attack` `75.0%`, Stage 2 `DoS`, GT `Normal`; `#048024`: Stage 1 `Benign` `63.8%`, GT `Fuzzers`) — not captured in the live browser screenshot set.
- **Binary-Only Mode:** Verify & load Stage 1 only (leave Stage 2 `UNVERIFIED`), then analyze a flow -> falls back cleanly to `/predict` with explicit `Binary-Only Mode` notice (validated in Phase 7D.14 tests & browser acceptance).
