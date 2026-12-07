import React from 'react';
import { Icon } from './Icon';

/**
 * Offline Scientific Research Results & Empirical Evaluation (Phase 7D.17 — ORG-08, ORG-18).
 *
 * Organized into the 8-section scientific evaluation sequence:
 * 1. Dataset & Methodology
 * 2. Stage 1 Binary Detection
 * 3. Stage 2 Attack Classification (Oracle vs. Operational Routed)
 * 4. End-to-End Hierarchical Evaluation
 * 5. Research Limitations (Fuzzers & Minority Classes)
 * 6. Dataset Overlap Sensitivity (Phase 7D.16)
 * 7. Model Provenance & Security Evaluation
 * 8. Performance & Blockchain Overhead
 */
export function ResearchResults() {
  return (
    <div className="research-results-page" data-testid="research-results-page">
      <div className="console-section-header">
        <div>
          <h2 className="console-title">Research Results &amp; Empirical Evaluation</h2>
          <p className="console-subtitle">
            Offline scientific evaluation on the UNSW-NB15 benchmark (distinct from live session operational telemetry).
          </p>
        </div>
        <span className="badge badge-secondary">Offline Research Evaluation</span>
      </div>

      <div className="alert-box warning" style={{ marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Icon name="barChart" size={16} />
          <div>
            <strong>Evaluation Scope:</strong> Fixed offline benchmark metrics over <code>175,341</code> UNSW-NB15 testing records
            using canonical Random Forest artifacts. Interactive Dashboard counters reflect live SQLite audit history instead.
          </div>
        </div>
      </div>

      {/* Section 1 — Dataset and Methodology */}
      <div className="console-card" style={{ marginBottom: '1.25rem' }} data-testid="research-section-dataset">
        <div className="card-header">
          <h3 className="card-title">1. Dataset and Experimental Methodology</h3>
          <span className="badge badge-secondary">UNSW-NB15 Benchmark</span>
        </div>
        <div className="flow-spec-grid">
          <div className="spec-item">
            <span className="spec-label">Training Partition</span>
            <span className="spec-val font-mono">82,332 records</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Testing Partition</span>
            <span className="spec-val font-mono">175,341 records</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Input Features</span>
            <span className="spec-val font-mono">42 (39 numerical + 3 categorical)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Excluded Ground-Truth / ID Fields</span>
            <span className="spec-val font-mono">id, label, attack_cat</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Architecture</span>
            <span className="spec-val font-mono">Two-Stage Random Forest</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Evaluation Scope</span>
            <span className="spec-val font-mono">Offline Research Evaluation</span>
          </div>
        </div>
        <p className="font-xs text-secondary" style={{ marginTop: '0.75rem', marginBottom: 0 }}>
          Preprocessing fits median numeric imputation, StandardScaler, and OneHotEncoder strictly on the training split.
          Stage 1 separates Benign vs. Attack; Stage 2 (class-weighted <code>balanced</code>) classifies Stage 1 Attack flows into 9 categories.
        </p>
      </div>

      {/* Section 2 — Stage 1 Binary Detection */}
      <div className="console-card" style={{ marginBottom: '1.25rem' }} data-testid="research-section-stage1">
        <div className="card-header">
          <h3 className="card-title">2. Stage 1: Binary Detection Performance (iot-ids-rf)</h3>
          <span className="badge badge-verified">N = 175,341 Test Flows</span>
        </div>
        <div className="research-metrics-grid">
          <div className="research-metric-box">
            <span className="metric-label">Accuracy</span>
            <strong className="metric-val font-mono">90.30%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Precision</span>
            <strong className="metric-val font-mono">98.78%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Recall</span>
            <strong className="metric-val font-mono">86.82%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">F1 Score</span>
            <strong className="metric-val font-mono">92.41%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Specificity</span>
            <strong className="metric-val font-mono">97.71%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">False-Positive Rate</span>
            <strong className="metric-val font-mono text-warning">2.29%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">ROC-AUC</span>
            <strong className="metric-val font-mono">98.60%</strong>
          </div>
        </div>

        <div className="evidence-panel" style={{ marginTop: '1rem' }}>
          <strong style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.5rem' }}>
            Stage 1 Confusion Matrix (UNSW_NB15_testing-set.csv)
          </strong>
          <div className="flow-spec-grid">
            <div className="spec-item">
              <span className="spec-label">True Negatives (TN)</span>
              <span className="spec-val font-mono text-success">54,718</span>
            </div>
            <div className="spec-item">
              <span className="spec-label">False Positives (FP)</span>
              <span className="spec-val font-mono text-warning">1,282</span>
            </div>
            <div className="spec-item">
              <span className="spec-label">False Negatives (FN)</span>
              <span className="spec-val font-mono text-danger">15,730</span>
            </div>
            <div className="spec-item">
              <span className="spec-label">True Positives (TP)</span>
              <span className="spec-val font-mono text-success">103,611</span>
            </div>
          </div>
        </div>
      </div>

      {/* Section 3 — Stage 2 Attack Classification */}
      <div className="console-card" style={{ marginBottom: '1.25rem' }} data-testid="research-section-stage2">
        <div className="card-header">
          <h3 className="card-title">3. Stage 2: Attack Classification (iot-ids-attack-classifier)</h3>
          <span className="badge badge-secondary">Oracle vs. Operational Routed</span>
        </div>

        <div className="console-grid-2col" style={{ marginBottom: '1rem' }}>
          <div className="evidence-panel">
            <strong style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.5rem' }}>
              Oracle Evaluation (All Actual Attacks, N = 119,341)
            </strong>
            <div className="flow-spec-grid">
              <div className="spec-item">
                <span className="spec-label">Accuracy</span>
                <span className="spec-val font-mono">76.18%</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Macro F1</span>
                <span className="spec-val font-mono">53.06%</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Weighted F1</span>
                <span className="spec-val font-mono">77.50%</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Balanced Accuracy</span>
                <span className="spec-val font-mono">53.41%</span>
              </div>
            </div>
          </div>

          <div className="evidence-panel">
            <strong style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.5rem' }}>
              Operational Routed True-Attack Evaluation (N = 103,611)
            </strong>
            <div className="flow-spec-grid">
              <div className="spec-item">
                <span className="spec-label">Routed Macro F1</span>
                <span className="spec-val font-mono">51.43%</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Routed Balanced Accuracy</span>
                <span className="spec-val font-mono">51.20%</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Correctly Categorized Attacks</span>
                <span className="spec-val font-mono">76,870 / 103,611</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Category Confusions</span>
                <span className="spec-val font-mono">26,741</span>
              </div>
            </div>
          </div>
        </div>
        <p className="font-xs text-secondary" style={{ marginBottom: 0 }}>
          Oracle metrics evaluate Stage 2 directly on all 119,341 true attack records; operational routed metrics evaluate only the 103,611 true attacks forwarded by Stage 1.
        </p>
      </div>

      {/* Section 4 — End-to-End Hierarchical Evaluation */}
      <div className="console-card" style={{ marginBottom: '1.25rem' }} data-testid="research-section-hierarchical">
        <div className="card-header">
          <h3 className="card-title">4. End-to-End Hierarchical Evaluation</h3>
          <span className="badge badge-secondary">10 Classes (Normal + 9 Attacks)</span>
        </div>
        <div className="research-metrics-grid">
          <div className="research-metric-box">
            <span className="metric-label">Evaluation Population</span>
            <strong className="metric-val font-mono">175,341 records</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Full Hierarchical Accuracy</span>
            <strong className="metric-val font-mono">75.05%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Full Hierarchical Macro F1</span>
            <strong className="metric-val font-mono">49.74%</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Benign Flows Bypassing Stage 2</span>
            <strong className="metric-val font-mono">70,448</strong>
          </div>
        </div>
      </div>

      {/* Section 5 — Research Limitations */}
      <div className="console-card" style={{ marginBottom: '1.25rem' }} data-testid="research-section-limitations">
        <div className="card-header">
          <h3 className="card-title">5. Research Limitations (Cascade Bottleneck &amp; Class Imbalance)</h3>
          <span className="badge badge-warning">Up to 428.89:1 Imbalance</span>
        </div>
        <div className="flow-spec-grid">
          <div className="spec-item">
            <span className="spec-label">Fuzzers Actual Records</span>
            <span className="spec-val font-mono">18,184</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Fuzzers Routed to Stage 2</span>
            <span className="spec-val font-mono">4,664 (25.65%)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Fuzzers Missed by Stage 1</span>
            <span className="spec-val font-mono text-danger">13,520 (74.35% miss rate)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Fuzzers End-to-End Recall</span>
            <span className="spec-val font-mono text-danger">14.83% (2,696 E2E TP)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Analysis End-to-End Recall</span>
            <span className="spec-val font-mono text-danger">2.95%</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Worms End-to-End Recall</span>
            <span className="spec-val font-mono text-danger">15.38%</span>
          </div>
        </div>
        <p className="font-xs text-secondary" style={{ marginTop: '0.75rem', marginBottom: 0 }}>
          Stage 2 is strictly gated on Stage 1 Attack predictions and cannot recover attack flows that Stage 1 classifies as Benign.
        </p>
      </div>

      {/* Section 6 — Dataset Overlap Sensitivity (Phase 7D.16) */}
      <div className="console-card" style={{ marginBottom: '1.25rem' }} data-testid="research-section-overlap">
        <div className="card-header">
          <h3 className="card-title">6. Dataset Overlap Sensitivity (Phase 7D.16)</h3>
          <span className="badge badge-secondary">1,302 Shared 42-Feature Vectors</span>
        </div>
        <p className="font-xs text-secondary" style={{ marginBottom: '0.75rem' }}>
          Across the canonical UNSW-NB15 partitions, <strong>1,302</strong> unique 42-feature vectors appear in both training and testing splits,
          affecting <strong>8,541</strong> training records (<strong>10.37%</strong>) and <strong>10,279</strong> testing records (<strong>5.86%</strong>).
        </p>
        <div style={{ overflowX: 'auto' }}>
          <table className="console-table" data-testid="overlap-sensitivity-table">
            <thead>
              <tr>
                <th>Evaluation Population</th>
                <th>Records (N)</th>
                <th>Stage 1 Accuracy</th>
                <th>Full Hierarchical Accuracy</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Full Testing Set</td>
                <td className="font-mono">175,341</td>
                <td className="font-mono">90.30%</td>
                <td className="font-mono">75.05%</td>
              </tr>
              <tr>
                <td>Non-Overlapping Subset</td>
                <td className="font-mono">165,062</td>
                <td className="font-mono">90.06%</td>
                <td className="font-mono">74.83%</td>
              </tr>
              <tr>
                <td>Overlapping Subset</td>
                <td className="font-mono">10,279</td>
                <td className="font-mono">94.14%</td>
                <td className="font-mono">78.45%</td>
              </tr>
            </tbody>
          </table>
        </div>
        <ul className="font-xs text-secondary" style={{ marginTop: '0.75rem', marginBottom: 0, paddingLeft: '1.25rem' }}>
          <li>Existing canonical models were evaluated without retraining; original benchmark results remain preserved.</li>
          <li>The origin of identical feature vectors remains unresolved from CSV inspection alone; this sensitivity check does not prove the absence of leakage, and higher overlapping-subset accuracy does not establish causation.</li>
        </ul>
      </div>

      {/* Section 7 — Model Provenance and Security Evaluation */}
      <div className="console-card" style={{ marginBottom: '1.25rem' }} data-testid="research-section-security">
        <div className="card-header">
          <h3 className="card-title">7. Model Provenance and Security Validation Evidence</h3>
          <span className="badge badge-verified">Fail-Closed Verification Gate</span>
        </div>
        <p className="font-xs text-secondary" style={{ marginBottom: '0.75rem' }}>
          Observed system validation outcomes (distinct from statistical classification benchmarks):
        </p>
        <div className="flow-spec-grid">
          <div className="spec-item">
            <span className="spec-label">Registered Canonical Acceptance</span>
            <span className="spec-val font-mono text-success">VERIFIED (Stage 1 &amp; Stage 2)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Unauthorized Replacement Rejection</span>
            <span className="spec-val font-mono text-danger">HASH_MISMATCH (Load Blocked)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Missing Artifact Rejection</span>
            <span className="spec-val font-mono text-danger">FILE_NOT_FOUND (Load Blocked)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Unregistered Version Rejection</span>
            <span className="spec-val font-mono text-danger">NOT_REGISTERED (Load Blocked)</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Exact-Byte Secure Loading</span>
            <span className="spec-val font-mono">Bounded Snapshot + io.BytesIO</span>
          </div>
          <div className="spec-item">
            <span className="spec-label">Controlled Recovery</span>
            <span className="spec-val font-mono">Resets to UNVERIFIED / UNLOADED</span>
          </div>
        </div>
      </div>

      {/* Section 8 — Performance and Blockchain Overhead */}
      <div className="console-card" data-testid="research-section-overhead">
        <div className="card-header">
          <h3 className="card-title">8. Performance and Blockchain Overhead</h3>
          <span className="badge badge-verified">0 Per-Flow Queries</span>
        </div>
        <div className="research-metrics-grid">
          <div className="research-metric-box">
            <span className="metric-label">SHA-256 Hashing (N=30)</span>
            <strong className="metric-val font-mono">5.65 ms</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Historical Pre-Load Gate (N=30, Phase 7B.3)</span>
            <strong className="metric-val font-mono">20.31 ms</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Stage 1 Inference (N=100)</span>
            <strong className="metric-val font-mono">21.04 ms</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Stage 2 Inference (N=100)</span>
            <strong className="metric-val font-mono">23.09 ms</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Hierarchical Inference (N=100)</span>
            <strong className="metric-val font-mono">32.06 ms</strong>
          </div>
          <div className="research-metric-box">
            <span className="metric-label">Per-Flow Blockchain Queries</span>
            <strong className="metric-val font-mono text-success">0 queries</strong>
          </div>
        </div>
        <p className="font-xs text-secondary" style={{ marginTop: '0.75rem', marginBottom: 0 }}>
          Measurement provenance: Phase 7B.3 evaluation (<code>experiments/hierarchical_ids_evaluation.py</code>) on local EVM;
          Phase 4/7B FastAPI endpoint benchmark (<code>experiments/backend_latency_experiment.py</code>) measured <code>39.16 ms</code> verification / <code>52.40 ms</code> `/predict`.
          Older Phase 7B.3 gate timings precede Phase 7D.13 exact-byte in-memory snapshot loading.
        </p>
      </div>
    </div>
  );
}
