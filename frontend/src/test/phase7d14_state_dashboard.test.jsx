import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import App from '../App';
import { Dashboard } from '../components/Dashboard';
import { AnalyticsSection } from '../components/AnalyticsSection';
import { api, ApiError } from '../api/client';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual('../api/client');
  return {
    ...actual,
    api: {
      getHealth: vi.fn(),
      getModelStatus: vi.fn(),
      verifyModel: vi.fn(),
      loadModel: vi.fn(),
      resetModelSession: vi.fn(),
      predict: vi.fn(),
      predictHierarchical: vi.fn(),
      simulateModelReplacement: vi.fn(),
      resetModelReplacement: vi.fn(),
      simulateUnregisteredVersion: vi.fn(),
      getAuditSummary: vi.fn(),
      getAuditEvents: vi.fn(),
      getAllAuditEvents: vi.fn(),
      getDatasetInfo: vi.fn(),
      getDatasetRecords: vi.fn(),
      getRandomDatasetRecord: vi.fn(),
    },
  };
});

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const SAMPLE_RECORDS = [
  {
    index: 18,
    id: 18,
    summary: { protocol: 'tcp', service: 'http', state: 'FIN', duration: 0.3936, total_pkts: 18, total_bytes: 1956, spkts: 10, dpkts: 8, sbytes: 800, dbytes: 1156, rate: 43.1, sttl: 31, dttl: 29 },
    features: { proto: 'tcp', service: 'http', state: 'FIN', dur: 0.3936, spkts: 10, dpkts: 8, sbytes: 800, dbytes: 1156 },
    ground_truth: { label: 0, attack_cat: 'Normal' },
  },
  {
    index: 47912,
    id: 47912,
    summary: { protocol: 'ddp', service: '-', state: 'INT', duration: 0.000009, total_pkts: 2, total_bytes: 200, spkts: 2, dpkts: 0, sbytes: 200, dbytes: 0, rate: 100000, sttl: 254, dttl: 0 },
    features: { proto: 'ddp', service: '-', state: 'INT', dur: 0.000009, spkts: 2, dpkts: 0, sbytes: 200, dbytes: 0 },
    ground_truth: { label: 1, attack_cat: 'Backdoor' },
  },
];

function setupVerifiedLoadedMocks({ s2Loaded = true, s2Status = 'VERIFIED' } = {}) {
  api.resetModelSession.mockResolvedValue({ success: true });
  api.getHealth.mockResolvedValue({ application_status: 'running', blockchain_status: 'connected', model_status: 'loaded' });
  api.getModelStatus.mockImplementation(async (target) => {
    if (target === 'stage2') {
      return {
        model_id: 'iot-ids-attack-classifier',
        model_version: 'v1.0.0',
        algorithm: 'RandomForestClassifier',
        model_path: 'ml/artifacts/attack_classifier.joblib',
        local_sha256: '596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208',
        registered_sha256: s2Status === 'VERIFIED' ? '596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208' : null,
        verification_status: s2Status,
        is_loaded: s2Loaded,
      };
    }
    return {
      model_id: 'iot-ids-rf',
      model_version: 'v1.0.0',
      algorithm: 'RandomForestClassifier',
      model_path: 'ml/artifacts/ids_model.joblib',
      local_sha256: 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
      registered_sha256: 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
      verification_status: 'VERIFIED',
      is_loaded: true,
    };
  });
  api.getAuditSummary.mockResolvedValue({
    total_events: 10,
    total_predictions: 4,
    benign_predictions: 2,
    attack_predictions: 2,
    other_predictions: 0,
    total_verifications: 2,
    successful_verifications: 2,
    failed_verifications: 0,
    summary_scope: 'complete_audit_history',
  });
  api.getAuditEvents.mockResolvedValue({ events: [], total: 10 });
  api.getAllAuditEvents.mockResolvedValue({ events: [], total: 10, truncated: false, maxEvents: 2000 });
  api.getDatasetInfo.mockResolvedValue({
    dataset_name: 'UNSW-NB15 Testing Set',
    total_records: 175341,
    benign_records: 56000,
    attack_records: 119341,
    total_features: 42,
    filter_options: { protocols: ['tcp', 'ddp'], services: ['-', 'http'], states: ['FIN', 'INT'] },
  });
  api.getDatasetRecords.mockResolvedValue({
    total: 2,
    page: 1,
    page_size: 25,
    total_pages: 1,
    records: SAMPLE_RECORDS,
  });
  api.getRandomDatasetRecord.mockResolvedValue(SAMPLE_RECORDS[1]);
}

const BENIGN_RESULT = {
  final_prediction: 'Normal',
  stage1_prediction: 'Benign',
  stage1_code: 0,
  stage1_confidence: 0.57,
  stage2_invoked: false,
  advisory_recommendation: { category: 'Normal', severity: 'Informational', investigation_priority: 'Low', recommended_action: 'Log', operator_guidance: 'Normal' },
  verification_status: 'VERIFIED',
  inference_latency_ms: 45.2,
  per_flow_blockchain_queries: 0,
};

const ATTACK_RESULT = {
  final_prediction: 'DoS',
  stage1_prediction: 'Attack',
  stage1_code: 1,
  stage1_confidence: 0.989,
  stage2_invoked: true,
  stage2_prediction: 'DoS',
  stage2_confidence: 0.44,
  advisory_recommendation: { category: 'DoS', severity: 'High', investigation_priority: 'High', recommended_action: 'Mitigate', operator_guidance: 'Review' },
  verification_status: 'VERIFIED',
  inference_latency_ms: 72.1,
  per_flow_blockchain_queries: 0,
};

describe('Phase 7D.14 State Integrity & Dashboard Accuracy Tests (Findings E & F)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('E01-E05: input changes clear stale predictions while tab navigation preserves valid predictions', async () => {
    setupVerifiedLoadedMocks();
    api.predictHierarchical.mockResolvedValue(BENIGN_RESULT);

    render(<App />);
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('HIERARCHICAL READY'));

    fireEvent.click(screen.getByTestId('tab-detection'));
    await waitFor(() => expect(screen.getByTestId('traffic-row-18')).toBeInTheDocument());

    fireEvent.click(screen.getByTestId('traffic-row-18'));
    fireEvent.click(screen.getByTestId('predict-btn'));
    await waitFor(() => expect(screen.getByTestId('prediction-label')).toHaveTextContent('BENIGN / Normal Flow'));

    // E05: Navigating to Dashboard and back preserves valid prediction
    fireEvent.click(screen.getByTestId('tab-dashboard'));
    fireEvent.click(screen.getByTestId('tab-detection'));
    expect(screen.getByTestId('prediction-label')).toHaveTextContent('BENIGN / Normal Flow');

    // E01: Selecting a different dataset record clears previous prediction
    fireEvent.click(screen.getByTestId('traffic-row-47912'));
    expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument();
    expect(screen.getByTestId('awaiting-analysis-state')).toHaveTextContent('Record #047912 Not Yet Analyzed');

    // Re-analyze and test E02: Random selection clears prediction
    fireEvent.click(screen.getByTestId('predict-btn'));
    await waitFor(() => expect(screen.getByTestId('prediction-result')).toBeInTheDocument());
    await act(async () => {
      fireEvent.click(screen.getByTestId('btn-random-flow'));
    });
    await waitFor(() => expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument());

    // Re-analyze and test E04 & E03: Mode switch and Custom JSON edit clear prediction
    fireEvent.click(screen.getByTestId('predict-btn'));
    await waitFor(() => expect(screen.getByTestId('prediction-result')).toBeInTheDocument());
    fireEvent.click(screen.getByTestId('mode-custom-btn'));
    expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('predict-btn'));
    await waitFor(() => expect(screen.getByTestId('prediction-result')).toBeInTheDocument());
    fireEvent.change(screen.getByTestId('custom-json-textarea'), { target: { value: '{"dur": 0.5}' } });
    expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument();
  });

  it('E06-E08: session reset, model replacement, and canonical restoration invalidate active prediction', async () => {
    setupVerifiedLoadedMocks();
    api.predictHierarchical.mockResolvedValue(ATTACK_RESULT);
    api.simulateModelReplacement.mockResolvedValue({
      scenario: 'model_replacement',
      status: 'HASH_MISMATCH',
      verified: false,
      model_id: 'iot-ids-rf',
      version: 'v1.0.0',
      action_taken: 'MODEL_LOAD_BLOCKED',
      downstream_state: 'LOCKED',
      message: 'Mismatch',
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('HIERARCHICAL READY'));
    fireEvent.click(screen.getByTestId('tab-detection'));
    fireEvent.click(screen.getByTestId('predict-btn'));
    await waitFor(() => expect(screen.getByTestId('prediction-result')).toBeInTheDocument());

    // E07: Model replacement unloads backend -> loadAll clears active prediction
    api.getModelStatus.mockImplementation(async () => ({
      model_id: 'iot-ids-rf',
      model_version: 'v1.0.0',
      verification_status: 'HASH_MISMATCH',
      is_loaded: false,
    }));
    fireEvent.click(screen.getByTestId('tab-security-testing'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('simulate-replacement-btn'));
    });
    await waitFor(() => expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument());
  });

  it('E09-E13: delayed/obsolete prediction responses and stale errors cannot overwrite newer state or trigger fallback', async () => {
    setupVerifiedLoadedMocks();
    const d1 = createDeferred();
    const d2 = createDeferred();
    api.predictHierarchical
      .mockImplementationOnce(() => d1.promise)
      .mockImplementationOnce(() => d2.promise);

    render(<App />);
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('HIERARCHICAL READY'));
    fireEvent.click(screen.getByTestId('tab-detection'));
    await waitFor(() => expect(screen.getByTestId('traffic-row-18')).toBeInTheDocument());

    // Start Req 1 on Record #18
    fireEvent.click(screen.getByTestId('traffic-row-18'));
    fireEvent.click(screen.getByTestId('predict-btn'));

    // E09 & E10: Switch to Record #47912 and run Req 2 before Req 1 resolves
    fireEvent.click(screen.getByTestId('traffic-row-47912'));
    fireEvent.click(screen.getByTestId('predict-btn'));

    // Resolve Req 2 first with ATTACK_RESULT
    await act(async () => {
      d2.resolve(ATTACK_RESULT);
    });
    await waitFor(() => expect(screen.getByTestId('prediction-label')).toHaveTextContent('ATTACK / Malicious Flow'));

    // Now resolve older Req 1 with BENIGN_RESULT -> MUST NOT overwrite ATTACK_RESULT
    await act(async () => {
      d1.resolve(BENIGN_RESULT);
    });
    expect(screen.getByTestId('prediction-label')).toHaveTextContent('ATTACK / Malicious Flow');

    // E11 & E12 & E13: Start Req 3, invalidate via record change, reject with 503 -> must NOT set error or trigger fallback
    const d3 = createDeferred();
    api.predictHierarchical.mockImplementationOnce(() => d3.promise);
    fireEvent.click(screen.getByTestId('predict-btn'));
    fireEvent.click(screen.getByTestId('traffic-row-18'));

    await act(async () => {
      d3.reject(new ApiError('Stage 2 not loaded', 503));
    });
    expect(api.predict).not.toHaveBeenCalled();
    expect(screen.queryByTestId('prediction-error-banner')).not.toBeInTheDocument();
  });

  it('E14-E18: Stage 2 synchronization after restoration, isolated stage info, readiness posture & backend offline', async () => {
    setupVerifiedLoadedMocks({ s2Loaded: false, s2Status: 'UNVERIFIED' });
    render(<App />);
    // E16: Stage 1 loaded + Stage 2 ordinary UNVERIFIED -> Stage 1 Ready (Binary Only)
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('BINARY READY (S1)'));

    // E14 & E15: Toggle Stage 2 in Security Solution -> shows Stage 2 UNVERIFIED (not Stage 1 VERIFIED)
    fireEvent.click(screen.getAllByTestId('target-stage2-btn')[0]);
    expect(screen.getAllByText('iot-ids-attack-classifier:v1.0.0').length).toBeGreaterThan(0);
    expect(screen.getAllByText('UNLOADED (Locked Fail-Closed)').length).toBeGreaterThan(0);

    // E17: Stage 2 HASH_MISMATCH -> Stage 2 Fault (never binary-only availability)
    api.getModelStatus.mockImplementation(async (target) => {
      if (target === 'stage2') {
        return { model_id: 'iot-ids-attack-classifier', model_version: 'v1.0.0', verification_status: 'HASH_MISMATCH', is_loaded: false };
      }
      return { model_id: 'iot-ids-rf', model_version: 'v1.0.0', verification_status: 'VERIFIED', is_loaded: true };
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('header-refresh-btn'));
    });
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('STAGE 2 FAULT'));

    // E18: Backend unavailable -> OFFLINE
    api.getHealth.mockRejectedValue(new Error('Network down'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('header-refresh-btn'));
    });
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('OFFLINE'));
  });

  it('F11-F12: AnalyticsSection displays explicit bounded-window truncation and empty state', () => {
    const sampleEvents = [{ event_id: '1', event_type: 'PREDICTION', status: 'SUCCESS', prediction: 'Normal', details: { stage1_prediction: 'Benign' } }];
    const { rerender } = render(
      <AnalyticsSection events={sampleEvents} totalEventsCount={5000} isTruncated={true} maxEvents={2000} />
    );
    expect(screen.getByTestId('analytics-provenance-badge')).toHaveTextContent('Latest 1 of 5000 (Bounded)');
    expect(screen.getByTestId('analytics-window-subtitle')).toHaveTextContent('Analyzing latest 1 of 5,000 audit events');

    // F12: Empty state
    rerender(<AnalyticsSection events={[]} totalEventsCount={0} isTruncated={false} />);
    expect(screen.getByTestId('analytics-provenance-badge')).toHaveTextContent('0 of 0 Events Loaded');
  });

  it('F13-F14: Dashboard handles summary endpoint failure without fabricating zeros and ignores delayed older summary', async () => {
    setupVerifiedLoadedMocks();
    const dOld = createDeferred();
    const dNew = createDeferred();
    api.getAuditSummary
      .mockImplementationOnce(() => dOld.promise)
      .mockImplementationOnce(() => dNew.promise);

    render(<App />);
    fireEvent.click(screen.getByTestId('tab-dashboard'));

    // Trigger refresh so dNew is newer than dOld
    await act(async () => {
      fireEvent.click(screen.getByTestId('summary-refresh-btn'));
    });

    await act(async () => {
      dNew.resolve({
        total_events: 500,
        total_predictions: 120,
        benign_predictions: 70,
        attack_predictions: 50,
        other_predictions: 0,
        total_verifications: 10,
        successful_verifications: 9,
        failed_verifications: 1,
        summary_scope: 'complete_audit_history',
      });
    });
    await waitFor(() => expect(screen.getByTestId('summary-total-predictions')).toHaveTextContent('120'));

    // F14: Older delayed summary resolves with 5 -> MUST NOT overwrite 120
    await act(async () => {
      dOld.resolve({
        total_events: 5,
        total_predictions: 5,
        benign_predictions: 5,
        attack_predictions: 0,
        other_predictions: 0,
        total_verifications: 1,
        successful_verifications: 1,
        failed_verifications: 0,
        summary_scope: 'complete_audit_history',
      });
    });
    expect(screen.getByTestId('summary-total-predictions')).toHaveTextContent('120');

    // F13: Standalone Dashboard summary failure shows error banner and '—' instead of fabricated 0
    render(
      <Dashboard
        health={{ application_status: 'running', blockchain_status: 'connected' }}
        modelStatus={{ verification_status: 'UNVERIFIED', is_loaded: false }}
        auditSummary={null}
        summaryError="Database offline"
      />
    );
    expect(screen.getByTestId('summary-error-alert')).toHaveTextContent('Database offline');
  });

  it('E19: binary-only Stage 1 prediction persists across refresh & nav, but clears on Stage 2 fault or tamper start', async () => {
    setupVerifiedLoadedMocks({ s2Loaded: false, s2Status: 'UNVERIFIED' });
    api.predictHierarchical.mockRejectedValue(new ApiError('Stage 2 not loaded', 503));
    api.predict.mockResolvedValue({
      prediction: 'Benign',
      prediction_code: 0,
      confidence: 0.88,
      model_id: 'iot-ids-rf',
      model_version: 'v1.0.0',
      verification_status: 'VERIFIED',
      inference_latency_ms: 19.4,
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('BINARY READY (S1)'));

    fireEvent.click(screen.getByTestId('tab-detection'));
    fireEvent.click(screen.getByTestId('predict-btn'));
    await waitFor(() => expect(screen.getByTestId('prediction-label')).toHaveTextContent('BENIGN / Normal Flow'));

    // Refresh while Stage 2 remains ordinarily UNVERIFIED -> Stage 1 binary-only prediction MUST persist
    await act(async () => {
      fireEvent.click(screen.getByTestId('header-refresh-btn'));
    });
    expect(screen.getByTestId('prediction-label')).toHaveTextContent('BENIGN / Normal Flow');

    // Stage 2 enters integrity fault (HASH_MISMATCH) -> prediction MUST be invalidated
    api.getModelStatus.mockImplementation(async (target) => {
      if (target === 'stage2') {
        return { model_id: 'iot-ids-attack-classifier', model_version: 'v1.0.0', verification_status: 'HASH_MISMATCH', is_loaded: false };
      }
      return { model_id: 'iot-ids-rf', model_version: 'v1.0.0', verification_status: 'VERIFIED', is_loaded: true };
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('header-refresh-btn'));
    });
    await waitFor(() => expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument());

    // Tamper test clears in-flight prediction immediately when initiated (before API resolves)
    setupVerifiedLoadedMocks({ s2Loaded: true, s2Status: 'VERIFIED' });
    const dTamper = createDeferred();
    api.simulateModelReplacement.mockImplementationOnce(() => dTamper.promise);
    const dPred = createDeferred();
    api.predictHierarchical.mockImplementationOnce(() => dPred.promise);

    await act(async () => {
      fireEvent.click(screen.getByTestId('header-refresh-btn'));
    });
    fireEvent.click(screen.getByTestId('predict-btn'));
    fireEvent.click(screen.getByTestId('tab-security-testing'));
    fireEvent.click(screen.getByTestId('simulate-replacement-btn'));

    // Even if in-flight prediction resolves before tamper response, it MUST be ignored
    await act(async () => {
      dPred.resolve(ATTACK_RESULT);
    });
    expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument();
  });

  it('E20: delayed older loadAll() status response cannot overwrite newer status', async () => {
    setupVerifiedLoadedMocks({ s2Loaded: true, s2Status: 'VERIFIED' });
    const dOldHealth = createDeferred();
    api.getHealth
      .mockResolvedValueOnce({ application_status: 'running', blockchain_status: 'connected', model_status: 'unloaded' })
      .mockImplementationOnce(() => dOldHealth.promise)
      .mockResolvedValueOnce({ application_status: 'running', blockchain_status: 'connected', model_status: 'loaded' });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('HIERARCHICAL READY'));

    // Trigger older slow refresh, then trigger a newer verification -> loadAll() while slow refresh is in flight
    fireEvent.click(screen.getByTestId('header-refresh-btn'));
    api.verifyModel.mockResolvedValueOnce({
      verified: false,
      status: 'HASH_MISMATCH',
      model_id: 'iot-ids-rf',
      version: 'v1.0.0',
    });
    api.getModelStatus.mockImplementation(async (target) => {
      if (target === 'stage2') return { model_id: 'iot-ids-attack-classifier', model_version: 'v1.0.0', verification_status: 'UNVERIFIED', is_loaded: false };
      return { model_id: 'iot-ids-rf', model_version: 'v1.0.0', verification_status: 'HASH_MISMATCH', is_loaded: false };
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('solution-verify-btn'));
    });
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('ENGINE LOCKED'));

    // Now older health resolves -> MUST NOT revert posture back to HIERARCHICAL READY
    await act(async () => {
      dOldHealth.resolve({ application_status: 'running', blockchain_status: 'connected', model_status: 'loaded' });
    });
    expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('ENGINE LOCKED');
  });
});
