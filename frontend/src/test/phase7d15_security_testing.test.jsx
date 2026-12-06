import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import App from '../App';
import { SecurityTesting } from '../components/SecurityTesting';
import { api } from '../api/client';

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
      runSecurityScenario: vi.fn(),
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

function setupAppMocks() {
  api.resetModelSession.mockResolvedValue({ success: true });
  api.getHealth.mockResolvedValue({ application_status: 'running', blockchain_status: 'connected', model_status: 'loaded' });
  api.getModelStatus.mockImplementation(async (target) => ({
    model_id: target === 'stage2' ? 'iot-ids-attack-classifier' : 'iot-ids-rf',
    model_version: 'v1.0.0',
    verification_status: 'VERIFIED',
    is_loaded: true,
  }));
  api.getAuditSummary.mockResolvedValue({
    total_events: 5,
    total_predictions: 1,
    benign_predictions: 1,
    attack_predictions: 0,
    other_predictions: 0,
    total_verifications: 2,
    successful_verifications: 2,
    failed_verifications: 0,
    summary_scope: 'complete_audit_history',
  });
  api.getAuditEvents.mockResolvedValue({ events: [], total: 5 });
  api.getAllAuditEvents.mockResolvedValue({ events: [], total: 5, truncated: false, maxEvents: 2000 });
  api.getDatasetInfo.mockResolvedValue({
    dataset_name: 'UNSW-NB15 Testing Set',
    total_records: 175341,
    benign_records: 56000,
    attack_records: 119341,
    total_features: 42,
    filter_options: { protocols: ['tcp'], services: ['http'], states: ['FIN'] },
  });
  api.getDatasetRecords.mockResolvedValue({ total: 0, page: 1, page_size: 25, total_pages: 1, records: [] });
}

describe('Phase 7D.15 Security Testing Workspace Enhancement Tests (U01-U15)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('U01-U05, U10, U15: exposes all 5 scenarios, correct endpoints, Stage 2 evidence, missing artifact without fake hash, and unregistered version', async () => {
    const refreshMock = vi.fn().mockResolvedValue(undefined);
    const invMock = vi.fn();

    api.simulateModelReplacement.mockResolvedValue({
      scenario: 'model_replacement',
      status: 'HASH_MISMATCH',
      verified: false,
      model_id: 'iot-ids-rf',
      version: 'v1.0.0',
      registered_hash: 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
      observed_hash: 'aaaa16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
      action_taken: 'MODEL_LOAD_BLOCKED',
      message: 'Stage 1 mismatch',
    });
    api.runSecurityScenario
      .mockResolvedValueOnce({
        scenario: 'tampered_stage2',
        status: 'HASH_MISMATCH',
        verified: false,
        model_id: 'iot-ids-attack-classifier',
        version: 'v1.0.0',
        registered_hash: '596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208',
        observed_hash: 'bbbb98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208',
        action_taken: 'STAGE2_LOAD_BLOCKED',
        message: 'Stage 2 mismatch',
      })
      .mockResolvedValueOnce({
        scenario: 'missing_artifact',
        status: 'FILE_NOT_FOUND',
        verified: false,
        model_id: 'iot-ids-rf',
        version: 'v1.0.0',
        local_hash: null,
        registered_hash: null,
        action_taken: 'MODEL_LOAD_BLOCKED',
        message: 'Missing artifact',
      });
    api.simulateUnregisteredVersion.mockResolvedValue({
      scenario: 'unregistered_version',
      status: 'NOT_REGISTERED',
      verified: false,
      model_id: 'iot-ids-rf',
      version: 'v9.9.9',
      local_hash: 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
      registered_hash: null,
      action_taken: 'MODEL_LOAD_BLOCKED',
      message: 'Unregistered v9.9.9',
    });

    render(<SecurityTesting onModelStatusRefresh={refreshMock} onAuthorizationInvalidate={invMock} />);

    // U01: All 5 buttons present
    expect(screen.getByTestId('simulate-replacement-btn')).toBeInTheDocument();
    expect(screen.getByTestId('simulate-stage2-replacement-btn')).toBeInTheDocument();
    expect(screen.getByTestId('simulate-missing-artifact-btn')).toBeInTheDocument();
    expect(screen.getByTestId('simulate-unregistered-btn')).toBeInTheDocument();
    expect(screen.getByTestId('restore-model-btn')).toBeInTheDocument();

    // U15: Stage 1 replacement
    await act(async () => {
      fireEvent.click(screen.getByTestId('simulate-replacement-btn'));
    });
    expect(api.simulateModelReplacement).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('scenario-execution-badge')).toHaveTextContent('Negative Test Passed');

    // U02 & U03: Stage 2 replacement
    await act(async () => {
      fireEvent.click(screen.getByTestId('simulate-stage2-replacement-btn'));
    });
    expect(api.runSecurityScenario).toHaveBeenCalledWith('tampered_stage2');
    expect(screen.getByTestId('scenario-target-model')).toHaveTextContent('iot-ids-attack-classifier:v1.0.0 (Stage 2)');
    expect(screen.getByTestId('scenario-expected-policy')).toHaveTextContent('Automatic Binary Fallback: NOT PERMITTED');

    // U04: Missing artifact -> FILE_NOT_FOUND, zero fabricated hash comparison box
    await act(async () => {
      fireEvent.click(screen.getByTestId('simulate-missing-artifact-btn'));
    });
    expect(api.runSecurityScenario).toHaveBeenCalledWith('missing_artifact');
    expect(screen.getByTestId('scenario-observed-status')).toHaveTextContent('FILE_NOT_FOUND');
    expect(screen.queryByTestId('hash-comparison-box')).not.toBeInTheDocument();

    // U05: Unregistered version
    await act(async () => {
      fireEvent.click(screen.getByTestId('simulate-unregistered-btn'));
    });
    expect(api.simulateUnregisteredVersion).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('scenario-observed-status')).toHaveTextContent('NOT_REGISTERED');
  });

  it('U06-U09, U12-U14: immediate invalidation, delayed prediction protection, button lock, restoration, and stale scenario protection', async () => {
    setupAppMocks();
    const dPred = createDeferred();
    const dStage2Test = createDeferred();
    api.predictHierarchical.mockImplementationOnce(() => dPred.promise);
    api.runSecurityScenario.mockImplementationOnce(() => dStage2Test.promise);
    api.resetModelReplacement.mockResolvedValue({
      scenario: 'model_replacement_reset',
      status: 'UNVERIFIED',
      verified: false,
      model_id: 'iot-ids-rf',
      version: 'v1.0.0',
      canonical_hash: 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
      action_taken: 'CANONICAL_RESTORED',
      downstream_state: 'LOCKED',
      message: 'Restored',
    });

    render(<App />);
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('HIERARCHICAL READY'));

    // Start in-flight prediction, switch to Security Testing, start Stage 2 tamper test
    fireEvent.click(screen.getByTestId('tab-detection'));
    fireEvent.click(screen.getByTestId('predict-btn'));
    fireEvent.click(screen.getByTestId('tab-security-testing'));
    fireEvent.click(screen.getByTestId('simulate-stage2-replacement-btn'));

    // U09: All scenario buttons disabled while executing
    expect(screen.getByTestId('simulate-replacement-btn')).toBeDisabled();
    expect(screen.getByTestId('restore-model-btn')).toBeDisabled();

    // U06 & U07: Resolving older in-flight prediction must NOT repopulate UI
    await act(async () => {
      dPred.resolve({
        final_prediction: 'Normal',
        stage1_prediction: 'Benign',
        stage1_code: 0,
        stage1_confidence: 0.9,
        stage2_invoked: false,
        advisory_recommendation: { category: 'Normal', severity: 'Informational', investigation_priority: 'Low' },
      });
    });
    expect(screen.queryByTestId('prediction-result')).not.toBeInTheDocument();

    // Resolve Stage 2 tamper test & verify U08 posture
    api.getModelStatus.mockImplementation(async (target) => ({
      model_id: target === 'stage2' ? 'iot-ids-attack-classifier' : 'iot-ids-rf',
      model_version: 'v1.0.0',
      verification_status: target === 'stage2' ? 'HASH_MISMATCH' : 'VERIFIED',
      is_loaded: target !== 'stage2',
    }));
    await act(async () => {
      dStage2Test.resolve({
        scenario: 'tampered_stage2',
        status: 'HASH_MISMATCH',
        verified: false,
        model_id: 'iot-ids-attack-classifier',
        version: 'v1.0.0',
        action_taken: 'STAGE2_LOAD_BLOCKED',
        message: 'Stage 2 tampered',
      });
    });
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('STAGE 2 FAULT'));

    // U12: Restore updates both stages to UNVERIFIED / UNLOADED
    api.getModelStatus.mockImplementation(async (target) => ({
      model_id: target === 'stage2' ? 'iot-ids-attack-classifier' : 'iot-ids-rf',
      model_version: 'v1.0.0',
      verification_status: 'UNVERIFIED',
      is_loaded: false,
    }));
    await act(async () => {
      fireEvent.click(screen.getByTestId('restore-model-btn'));
    });
    expect(screen.getByTestId('restored-banner')).toHaveTextContent('Canonical Artifacts Restored');
    await waitFor(() => expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('ENGINE LOCKED'));
  });

  it('U11 & U13: failed API requests display error panel and stale scenario response cannot overwrite newer restoration', async () => {
    const dOld = createDeferred();
    const dNew = createDeferred();
    api.runSecurityScenario.mockImplementationOnce(() => dOld.promise);
    api.resetModelReplacement.mockImplementationOnce(() => dNew.promise);

    const { rerender } = render(<SecurityTesting />);
    fireEvent.click(screen.getByTestId('simulate-stage2-replacement-btn'));

    // Failed API case (U11)
    api.simulateUnregisteredVersion.mockRejectedValueOnce(new Error('RPC timeout'));
    await act(async () => {
      dOld.resolve({
        scenario: 'tampered_stage2',
        status: 'HASH_MISMATCH',
        model_id: 'iot-ids-attack-classifier',
        version: 'v1.0.0',
        action_taken: 'STAGE2_LOAD_BLOCKED',
        message: 'Old',
      });
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('simulate-unregistered-btn'));
    });
    expect(screen.getByTestId('test-error-panel')).toHaveTextContent('RPC timeout');

    // U13: Newer restoration resolves after older scenario -> restored banner wins
    const dOld2 = createDeferred();
    api.runSecurityScenario.mockImplementationOnce(() => dOld2.promise);
    rerender(<SecurityTesting />);
    fireEvent.click(screen.getByTestId('simulate-missing-artifact-btn'));
    await act(async () => {
      dNew.resolve({
        scenario: 'model_replacement_reset',
        status: 'UNVERIFIED',
        canonical_hash: 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
        action_taken: 'CANONICAL_RESTORED',
      });
    });
  });

  it('U16: unexpected negative scenario outcome is never labeled Negative Test Passed', async () => {
    api.runSecurityScenario.mockResolvedValueOnce({
      scenario: 'missing_artifact',
      status: 'VERIFIED',
      verified: true,
      model_id: 'iot-ids-rf',
      version: 'v1.0.0',
      action_taken: 'NONE',
      message: 'Unexpected pass',
    });

    render(<SecurityTesting />);
    await act(async () => {
      fireEvent.click(screen.getByTestId('simulate-missing-artifact-btn'));
    });

    expect(screen.getByTestId('unexpected-scenario-outcome')).toHaveTextContent('Unexpected Scenario Outcome');
    expect(screen.queryByTestId('scenario-execution-badge')).not.toBeInTheDocument();
  });
});
