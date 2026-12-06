# Phase 7D.13 Validation Report

**Branch:** `phase7d13-security-hardening`  
**Date:** 2026-12-06  

---

## 1. Automated Test Commands & Outcomes

| Suite | Command | Result |
| :--- | :--- | :--- |
| **Phase 7D.13 Hardening Tests** | `.\.venv\Scripts\python.exe -m pytest tests/test_phase7d13_security_hardening.py -v` | **23 passed** (A01–A13, B01–B08, D01–D06) |
| **Full Backend Regression Suite** | `.\.venv\Scripts\python.exe -m pytest -q` | **152 passed** (129 baseline + 23 new) |
| **Frontend Vitest Suite** | `npm --prefix frontend test -- --run` | **107 passed** (6 test files) in 17.12s |
| **Frontend Production Build** | `npm --prefix frontend run build` | **PASS** (`vite build` in 952ms; 41 modules) |

---

## 2. Fault-Injection & Security Test Matrix

| Test ID | Scenario | Observed Outcome |
| :--- | :--- | :--- |
| **A01–A02** | Authorized Stage 1 & Stage 2 snapshot load | `LOADED`, `snapshot_sha256` matched canonical digest |
| **A03–A04** | Artifact modified or replaced after `verify()` | Rejected with `ModelLoadError(status="HASH_MISMATCH")`, `is_loaded=False`, evidence cleared |
| **A05** | Artifact deleted after `verify()` | Rejected with `ModelLoadError(status="FILE_NOT_FOUND")`, evidence cleared |
| **A06–A07** | Tampered bytes & post-snapshot disk mutation | `joblib.load` called `0` times on mismatch; `io.BytesIO` stream isolated from disk mutation |
| **A08–A09** | Reused invalidated evidence / cross-model evidence | Rejected with `NOT_VERIFIED` / `EVIDENCE_CONTEXT_MISMATCH` |
| **A10** | Authorized corrupt non-joblib payload | Fails safely (`SYSTEM_ERROR` / `DESERIALIZATION_FAILED`), `is_loaded=False` |
| **A11** | Canonical prediction compatibility (UNSW-NB15 rows 0, 10, 17) | Exact match on labels, categories, and probabilities (`atol=1e-4`); `0` per-flow queries |
| **B01–B08** | Concurrent `verify` vs `reset`, `load` vs `reset`, security test vs `load`, in-flight inference vs `reset`, deadlock & leak checks | Zero stale publications, zero deadlocks, consistent in-flight snapshot, post-reset `ModelNotReadyError` |
| **D01–D06** | Combined `/model/load`, Stage 2 `HASH_MISMATCH`, audit event, fallback block, unexpected exception, `legitimate` partial failure | Explicit `PARTIAL_LOAD` / `PARTIAL_AUTHORIZATION`, `stage2_error` populated, `MODEL_LOAD_BLOCKED` / `SYSTEM_ERROR` audited, no stack trace leaked |

---

## 3. Canonical SHA-256 Verification

- Stage 1: `dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5` (**VERIFIED**)
- Stage 2: `596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208` (**VERIFIED**)
- Training Dataset: `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` (**VERIFIED**)
- Testing Dataset: `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` (**VERIFIED**)

---

## 4. Live Application Validation Summary

- **Stack:** Ganache (`127.0.0.1:8545`, `ModelRegistry.sol` @ `0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab`), FastAPI (`127.0.0.1:8000`), Vite (`http://localhost:5173/`).
- **Verified Live Flow:**
  1. Initial `UNVERIFIED / UNLOADED` state confirmed.
  2. Stage 1 & Stage 2 verified and loaded sequentially.
  3. `Record #000018` -> `BENIGN / Normal Flow` (`57.0%`, `51.08 ms`, Stage 2 `Bypassed`).
  4. `Record #047912` -> `ATTACK / Malicious Flow` (`98.9%`, `78.70 ms`, Stage 2 `DoS` `44.0%`, Advisory `High`/`High`).
  5. Security Testing `Run Replacement Test` -> `HASH_MISMATCH`, `Model: UNLOADED`.
  6. Inference while locked -> rejected with `HTTP 503 Service Unavailable`.
  7. `Restore Canonical Model` -> `UNVERIFIED / UNLOADED`, followed by successful re-verification & loading.
  8. All 7 navigation workspaces verified (`Audit Log` showing `1119` events including new validation events).
  9. Final `page.reload()` returned application to `UNVERIFIED / UNLOADED`.
