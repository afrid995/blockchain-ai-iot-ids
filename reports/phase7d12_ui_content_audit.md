# Phase 7D.12 — UI Content Audit

**Project:** Blockchain-Based Provenance and Tamper-Evident Auditing for AI-Driven IoT Intrusion Detection  
**Date:** December 4, 2026  

---

## 1. Content Changes Ledger

| Workspace | Original Instructional / Slop Content | Reason for Removal / Modification | Replacement Content | Final Location | Essential Info Preserved |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **Navigation** | Multi-line tab subtitles (`End-to-End Problem & Workflow`, `System Overview & Session Summary`, etc.) + 7 emoji icons | Caused 7th tab to wrap onto row 2; redundant guide descriptions on nav tabs | Single-line workspace titles with 16px SVG line icons (`Icon.jsx`) | `Navigation.jsx` | Yes |
| **Header** | `OPERATIONS CONSOLE` uppercase badge + `🛡️` emoji + `● • UNVERIFIED` double bullet | Visual noise and double-bullet rendering defect | `SOC Console` tag, `shieldCheck` SVG icon, single status dot | `Header.jsx` | Yes |
| **Security Solution** | Quoted `"SECURITY OBJECTIVE"` essay paragraph + multi-sentence scope prose | Academic presentation copy cluttering operational landing view | Single concise subtitle: *"Pre-load SHA-256 verification against ModelRegistry.sol with off-chain ML inference."* + `Scope: Artifact Integrity` badge | `SecuritySolutionOverview.jsx` | Yes |
| **Security Solution** | 5-card `Operational Workspace Ownership` section with multi-sentence descriptions of each tab | Tutorial guide explaining what each tab does | Compact `Operational Workspaces` list with title, 3-word meta, and `Open` button | `SecuritySolutionOverview.jsx` | Yes |
| **Security Solution** | Verbose 7-stage lifecycle sub-labels (`Found on disk`, `Digest calculated`, `Record queried`, etc.) | Visual clutter inside small step boxes | Concise status pills (`Passed`, `Match`, `Verified`, `Authorized`, `Ready`, `Blocked`, `Locked`) | `SecuritySolutionOverview.jsx` | Yes |
| **Dashboard** | Raw `JSON.stringify(evt.details)` in `Recent Security Events` `DETAILS` column | Caused horizontal table overflow and unreadable JSON blobs | Formatted `Outcome` summary via `formatEventDetails(evt)` | `Dashboard.jsx` | Yes |
| **Dashboard** | `AnalyticsSection` located inside `ResearchResults.jsx` | Mixed live session operational analytics with offline benchmark tables | Relocated `AnalyticsSection` into `Dashboard.jsx` | `Dashboard.jsx` | Yes |
| **Intrusion Detection** | `Authentic Network Traffic Workbench` + verbose subtitle + emojis (`🔒`, `🎲`, `⚡`, `📡`, `ℹ️`, `📋`, `⚠️`) | Wordy framing and inconsistent emoji chrome | `Intrusion Detection Workbench` + concise subtitle + SVG line icons | `IntrusionDetection.jsx` | Yes |
| **Intrusion Detection** | Long multi-sentence post-inference ground-truth disclaimer | Unnecessary repetition | Concise 1-line notice: *"Quarantined from model input features; shown post-inference for benchmark comparison only."* | `IntrusionDetection.jsx` | Yes |
| **Model Security** | Missing spaces after colons (`Cryptographic Verification:`, etc.) + no copy buttons | Typography defect and poor usability for 64-hex hashes | Clean label/value spacing + `Icon` copy buttons for hashes and addresses | `ModelSecurity.jsx` | Yes |
| **Security Testing** | Multi-sentence scenario essays + emojis (`🔴`, `⚠️`, `↻`, `🧪`) + bright white buttons | Guide-like prose and harsh contrast on dark theme | Concise 1-line scenario descriptions + dark-theme semantic buttons | `SecurityTesting.jsx` | Yes |
| **Audit Log** | `TIMESTAMP (UTC)` header displaying local browser time + raw JSON always expanded in modal | Timezone label inaccuracy and large raw JSON by default | True UTC formatting (`YYYY-MM-DD HH:MM:SS`) + structured key-value details with `Raw JSON` toggle | `AuditLog.jsx` | Yes |

---

## 2. Remaining User-Visible Instructional / Scope Notices (Justified)

| Notice | Workspace | Justification |
| :--- | :--- | :--- |
| **Fail-Closed Gate Alert** (`Models are unverified or unloaded...`) | `Security Solution`, `Intrusion Detection` | Required operational state & action requirement explaining why inference is locked. |
| **Evaluation Scope Notice** (`N = 175,341` testing dataset vs interactive single-flow demo) | `Intrusion Detection` | Prevents misrepresenting interactive single-flow selection as full benchmark evaluation. |
| **Human Approval & Advisory-Only Disclaimer** | `Intrusion Detection` | Essential safety boundary: automated remediation is disabled. |
| **Ground-Truth Quarantine Notice** | `Intrusion Detection` | Clarifies that `label` / `attack_cat` are excluded from model inputs. |
| **Simulation Boundary Notice** | `Security Testing` | Clarifies that tampering tests use ephemeral copies and leave canonical models untouched. |
| **Local SQLite Boundary** | `Audit Log` | Prevents assuming SQLite audit logs are stored on-chain. |
| **Research Limitations & Cascade Error Analysis** | `Research Results` | Scientific integrity requirement (Fuzzers bottleneck, local EVM latency scope). |
