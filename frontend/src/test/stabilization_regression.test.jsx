import React from 'react';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { App } from '../App';
import { ModelSecurity } from '../components/ModelSecurity';
import { SecuritySolutionOverview } from '../components/SecuritySolutionOverview';
import { api, ApiError } from '../api/client';

describe('Phase 7D.12 Final Acceptance Stabilization & Regression Tests', () => {
  const stage1Hash = 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5';
  const stage2Hash = '596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208';

  const mockHealth = {
    status: 'ok',
    application_status: 'running',
    blockchain_status: 'connected',
    model_status: 'loaded',
  };

  const mockStage1Verified = {
    model_id: 'iot-ids-rf',
    model_version: 'v1.0.0',
    algorithm: 'RandomForestClassifier',
    model_path: 'ml/artifacts/ids_model.joblib',
    artifact_size_bytes: 6319677,
    local_sha256: stage1Hash,
    registered_sha256: stage1Hash,
    verification_status: 'VERIFIED',
    is_loaded: true,
    contract_address: '0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab',
    registrant: '0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1',
  };

  const mockStage2Unverified = {
    model_id: 'iot-ids-attack-classifier',
    model_version: 'v1.0.0',
    algorithm: 'RandomForestClassifier',
    model_path: 'ml/artifacts/attack_classifier.joblib',
    artifact_size_bytes: 19376646,
    local_sha256: stage2Hash,
    registered_sha256: stage2Hash,
    verification_status: 'UNVERIFIED',
    is_loaded: false,
    contract_address: '0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab',
    registrant: '0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1',
  };

  const mockAuditEmpty = { total: 0, limit: 10, offset: 0, events: [] };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(api, 'resetModelSession').mockResolvedValue({ status: 'UNVERIFIED', is_loaded: false });
    vi.spyOn(api, 'getDatasetInfo').mockResolvedValue({
      dataset_name: 'UNSW-NB15 Testing Set',
      total_records: 175341,
      benign_records: 56000,
      attack_records: 119341,
      sha256: 'bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa',
    });
    vi.spyOn(api, 'getDatasetRecords').mockResolvedValue({
      total: 0,
      page: 1,
      page_size: 25,
      total_pages: 1,
      records: [],
    });
  });

  it('1. Binary-only fallback displays explicit Binary-Only Mode notice on Attack and never claims Benign bypass', async () => {
    vi.spyOn(api, 'getHealth').mockResolvedValue(mockHealth);
    vi.spyOn(api, 'getModelStatus').mockImplementation(async (target) =>
      target === 'stage2' ? mockStage2Unverified : mockStage1Verified
    );
    vi.spyOn(api, 'getAuditEvents').mockResolvedValue(mockAuditEmpty);
    vi.spyOn(api, 'predictHierarchical').mockRejectedValue(
      new ApiError('Stage 2 model is not loaded.', 503)
    );
    const legacySpy = vi.spyOn(api, 'predict').mockResolvedValue({
      prediction: 'Attack',
      confidence: 0.91,
      model_id: 'iot-ids-rf',
      verification_status: 'VERIFIED',
      inference_latency_ms: 21.4,
    });

    render(<App />);
    fireEvent.click(screen.getByTestId('tab-detection'));

    await waitFor(() => {
      expect(screen.getByTestId('predict-btn')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('predict-btn'));

    await waitFor(() => {
      expect(legacySpy).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('prediction-label')).toHaveTextContent(/ATTACK \/ Malicious Flow/i);
      expect(screen.getByTestId('binary-only-notice')).toBeInTheDocument();
      expect(screen.getByTestId('binary-only-notice')).toHaveTextContent(/Binary-Only Mode \(Stage 1 Only\)/i);
      expect(screen.queryByTestId('stage2-bypassed')).not.toBeInTheDocument();
    });
  });

  it('2. Integrity failure (HASH_MISMATCH) on hierarchical endpoint fails closed and does NOT fall back to /predict', async () => {
    vi.spyOn(api, 'getHealth').mockResolvedValue(mockHealth);
    vi.spyOn(api, 'getModelStatus').mockImplementation(async (target) =>
      target === 'stage2' ? { ...mockStage2Unverified, verification_status: 'HASH_MISMATCH' } : mockStage1Verified
    );
    vi.spyOn(api, 'getAuditEvents').mockResolvedValue(mockAuditEmpty);
    vi.spyOn(api, 'predictHierarchical').mockRejectedValue(
      new ApiError('HASH_MISMATCH detected on Stage 2 model.', 503)
    );
    const legacySpy = vi.spyOn(api, 'predict');

    render(<App />);
    fireEvent.click(screen.getByTestId('tab-detection'));

    await waitFor(() => {
      expect(screen.getByTestId('predict-btn')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('predict-btn'));

    await waitFor(() => {
      expect(legacySpy).not.toHaveBeenCalled();
      expect(screen.getByText(/Inference Blocked \(HTTP 503\)/i)).toBeInTheDocument();
    });
  });

  it('3. ModelSecurity strictly isolates Stage 1 and Stage 2 metadata, sizes, hashes, and verification results', () => {
    const stage1VerifyResult = {
      model_id: 'iot-ids-rf',
      status: 'VERIFIED',
      local_hash: stage1Hash,
      registered_hash: stage1Hash,
      artifact_size_bytes: 6319677,
    };

    render(
      <ModelSecurity
        modelStatus={mockStage1Verified}
        stage2Status={mockStage2Unverified}
        isVerifying={false}
        verifyResult={stage1VerifyResult}
        isModelLoaded={true}
      />
    );

    // Stage 1 view
    expect(screen.getByTestId('model-id')).toHaveTextContent('iot-ids-rf');
    expect(screen.getByTestId('local-hash')).toHaveTextContent('dc5e16889ea247a4aa275f44');
    expect(screen.getByText(/6,319,677 bytes/i)).toBeInTheDocument();
    expect(screen.getByTestId('status-badge')).toHaveTextContent(/Verified/i);

    // Rapid switch to Stage 2 must NOT leak Stage 1 verifyResult or hash/size
    fireEvent.click(screen.getByTestId('target-stage2-btn'));

    expect(screen.getByTestId('model-id')).toHaveTextContent('iot-ids-attack-classifier');
    expect(screen.getByTestId('local-hash')).toHaveTextContent('596b98ce0b9ed9bb80c04cea');
    expect(screen.getByText(/19,376,646 bytes/i)).toBeInTheDocument();
    expect(screen.getByTestId('status-badge')).toHaveTextContent(/Unverified/i);
  });

  it('4. SecuritySolutionOverview isolates out-of-order async verification responses across rapid stage switching', async () => {
    let resolveStage1;
    const stage1Promise = new Promise((resolve) => {
      resolveStage1 = resolve;
    });

    const onVerifyMock = vi.fn().mockImplementation(() => stage1Promise);

    render(
      <SecuritySolutionOverview
        health={mockHealth}
        modelStatus={{ ...mockStage1Verified, verification_status: 'UNVERIFIED', is_loaded: false }}
        stage2Status={mockStage2Unverified}
        isModelLoaded={false}
        isVerifying={false}
        onVerify={onVerifyMock}
      />
    );

    // Trigger Stage 1 verification
    fireEvent.click(screen.getByTestId('solution-verify-btn'));

    // Rapidly switch to Stage 2 before Stage 1 resolves
    const selector = screen.getByTestId('stage-target-selector');
    fireEvent.click(within(selector).getByTestId('target-stage2-btn'));

    // Resolve Stage 1 response out-of-order while viewing Stage 2
    resolveStage1({
      model_id: 'iot-ids-rf',
      status: 'VERIFIED',
      local_hash: stage1Hash,
      registered_hash: stage1Hash,
      artifact_size_bytes: 6319677,
    });

    await waitFor(() => {
      // Stage 2 view must remain UNVERIFIED and show Stage 2 hash, not Stage 1
      expect(screen.getByTestId('solution-model-trust-badge')).toHaveTextContent(/UNVERIFIED/i);
      expect(screen.getByTestId('crypto-observed-hash')).toHaveTextContent('596b98ce0b9ed9bb');
    });

    // Switching back to Stage 1 shows the resolved Stage 1 VERIFIED result
    fireEvent.click(within(selector).getByTestId('target-stage1-btn'));
    expect(screen.getByTestId('solution-model-trust-badge')).toHaveTextContent(/VERIFIED/i);
    expect(screen.getByTestId('crypto-observed-hash')).toHaveTextContent('dc5e16889ea247a4');
  });

  it.each([
    ['NOT_REGISTERED (503)', () => new ApiError('NOT_REGISTERED: Stage 2 not registered.', 503), 'NOT_REGISTERED'],
    ['BLOCKCHAIN_UNAVAILABLE (503)', () => new ApiError('BLOCKCHAIN_UNAVAILABLE: RPC offline.', 503), 'BLOCKCHAIN_UNAVAILABLE'],
    ['FILE_NOT_FOUND (503)', () => new ApiError('FILE_NOT_FOUND: Artifact missing.', 503), 'FILE_NOT_FOUND'],
    ['HTTP 400 Bad Request', () => new ApiError('Feature value error', 400), 'UNVERIFIED'],
    ['HTTP 422 Unprocessable Entity', () => new ApiError('Invalid feature schema', 422), 'UNVERIFIED'],
    ['HTTP 500 Internal Server Error', () => new ApiError('Internal inference error', 500), 'UNVERIFIED'],
    ['Unexpected Network Failure (0)', () => new ApiError('Cannot connect to backend service', 0), 'UNVERIFIED'],
    ['Unknown Error Payload', () => new Error('Unexpected unknown failure'), 'UNVERIFIED'],
  ])('5. Strict allowlist blocks /predict fallback on %s', async (_label, makeError, s2VerifStatus) => {
    vi.spyOn(api, 'getHealth').mockResolvedValue(mockHealth);
    vi.spyOn(api, 'getModelStatus').mockImplementation(async (target) =>
      target === 'stage2' ? { ...mockStage2Unverified, verification_status: s2VerifStatus } : mockStage1Verified
    );
    vi.spyOn(api, 'getAuditEvents').mockResolvedValue(mockAuditEmpty);
    vi.spyOn(api, 'predictHierarchical').mockRejectedValue(makeError());
    const legacySpy = vi.spyOn(api, 'predict');

    render(<App />);
    fireEvent.click(screen.getByTestId('tab-detection'));

    await waitFor(() => {
      expect(screen.getByTestId('predict-btn')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('predict-btn'));

    await waitFor(() => {
      expect(legacySpy).not.toHaveBeenCalled();
      expect(screen.getByTestId('prediction-error-banner')).toBeInTheDocument();
    });
  });
});
