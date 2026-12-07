# Project Reorganization Implementation Plan

**Baseline:** `master @ c4e81fc086dded93e2136c1fe166fd1d158bec5b`  
**Constraint:** All steps below are **PROPOSED ONLY** (`PENDING USER APPROVAL`). Zero changes have been applied.

---

## 1. Guiding Principles (Minimal Rework)

1. **Do not break the `280`-test baseline** (`161` backend + `119` frontend) or canonical SHA-256 hashes.
2. **Do not delay Phase 7E** (*Tamper-Evident Auditing*, renamed from Phase 7F, Finding C) with unnecessary cosmetic refactoring.
3. **Preserve 100% of historical research evidence** — archive into `reports/history/`, never delete.

---

## 2. Implementation Groups & Sequencing

### Group A — Pre-Phase 7F Low-Risk Organization & Clarity (Recommended Next)
- **Objective:** Eliminate documentation clutter, prevent Stage 2 registration omissions after Ganache restarts, remove Dashboard count duplication, separate Security Testing recovery, and surface Phase 7D.16 research metrics in `ResearchResults.jsx`.
- **Included Change IDs:** `ORG-01`, `ORG-02`, `ORG-03`, `ORG-05`, `ORG-06`, `ORG-08`.
- **Timing:** **Before Phase 7F** (1 compact PR/phase; zero backend API or security-gate logic changes).
- **Expected Files Affected:**
  - `reports/README.md` (new), `reports/history/*` (moved historical reports)
  - `blockchain/scripts/register_model.py` (`--target stage1|stage2|all`)
  - `frontend/src/components/AnalyticsSection.jsx`, `SecurityTesting.jsx`, `ResearchResults.jsx`
- **Validation Required:** Re-run `pytest -q`, `vitest run`, `vite build`, and verify all markdown links.
- **Regression Risk:** **Low** (only UI presentation/test selectors in `AnalyticsSection` need minor test check).

### Group B — Core Academic Milestone: Phase 7F (Unchanged Scope)
- **Objective:** Implement SQLite hash-chaining (`prev_hash`, `entry_hash`) and on-chain batch/Merkle root anchoring to resolve **Finding C**.
- **Dependencies:** Group A optional; `AuditService`, `ModelRegistry.sol` (or new `AuditAnchor.sol`), `AuditLog.jsx`.
- **Timing:** **Phase 7F**.

### Group C — Post-Phase 7F Backend & Frontend Maintainability Refactor
- **Objective:** Split `backend/main.py` (`1,121` lines) into `backend/routers/*` + `SecurityTestingService`, split `IntrusionDetection.jsx` (`1,060+` lines) into subcomponents, remove redundant bottom mismatch card in `SecuritySolutionOverview.jsx`, and deduplicate `compute_file_sha256`.
- **Included Change IDs:** `ORG-04`, `ORG-07`, `ORG-09`, `ORG-10`, `ORG-11`, `ORG-12`.
- **Timing:** **After Phase 7F** (so Phase 7F is not blocked by structural refactoring).
- **Expected Files Affected:** `backend/main.py`, `backend/routers/*`, `backend/services/security_testing_service.py`, `frontend/src/components/{IntrusionDetection,SecuritySolutionOverview,Header}.jsx`, `ml/dataset.py`.
- **Validation Required:** Full `pytest -q` + `vitest run` + `vite build` + live API/browser smoke verification.
- **Regression Risk:** **Medium** (monkeypatched/unit test imports referencing `backend.main` internals must be preserved or updated carefully).

### Group D — Postponed / Ongoing Conventions
- **Included Change IDs:** `ORG-13` (domain-based test naming for *new* tests only — do not rename passing tests), `ORG-14` (`KEEP` baseline).
- **Timing:** **Postpone indefinitely / Ongoing** — zero benefit from renaming already-passing phase tests.

---

## 3. Acceptance Criteria for Any Approved Reorganization

1. All `161+` backend tests and `119+` frontend tests pass (`vite build` succeeds).
2. Canonical `.joblib` and `UNSW_NB15_*.csv` SHA-256 hashes remain bit-for-bit identical.
3. No Phase 7D.13–7D.15 security invariants (`AuthorizationEvidence`, `RLock`, `isObsolete()`, fail-closed HTTP `503`) are weakened.
4. All `README.md` and `reports/README.md` relative file links resolve cleanly.
