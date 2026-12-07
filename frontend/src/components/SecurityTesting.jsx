import React, { useState, useRef } from 'react';
import { api } from '../api/client';
import { Icon } from './Icon';

export function SecurityTesting({ onModelStatusRefresh, onAuthorizationInvalidate, onNavigate }) {
  const [isRunningTest, setIsRunningTest] = useState(false);
  const [activeScenarioKey, setActiveScenarioKey] = useState(null);
  const [testResult, setTestResult] = useState(null);
  const [testError, setTestError] = useState(null);
  const [showFullHashes, setShowFullHashes] = useState(false);
  const scenarioReqRef = useRef(0);

  const executeScenario = async (scenarioKey, apiCall, errorPrefix) => {
    const reqId = ++scenarioReqRef.current;
    if (onAuthorizationInvalidate) onAuthorizationInvalidate();
    setIsRunningTest(true);
    setActiveScenarioKey(scenarioKey);
    setTestError(null);
    try {
      const res = await apiCall();
      if (reqId !== scenarioReqRef.current) return;
      setTestResult(res);
      if (onModelStatusRefresh) {
        await onModelStatusRefresh();
      }
    } catch (err) {
      if (reqId !== scenarioReqRef.current) return;
      setTestError(`${errorPrefix}: ${err.message || 'HTTP Error'}`);
    } finally {
      if (reqId === scenarioReqRef.current) {
        setIsRunningTest(false);
        setActiveScenarioKey(null);
      }
    }
  };

  const handleRunReplacementTest = () =>
    executeScenario('tampered_stage1', () => api.simulateModelReplacement(), 'Stage 1 Replacement Test Failed');

  const handleRunStage2ReplacementTest = () =>
    executeScenario(
      'tampered_stage2',
      () => api.runSecurityScenario('tampered_stage2'),
      'Stage 2 Replacement Test Failed'
    );

  const handleRunMissingArtifactTest = () =>
    executeScenario(
      'missing_artifact',
      () => api.runSecurityScenario('missing_artifact'),
      'Missing Artifact Test Failed'
    );

  const handleRunUnregisteredVersionTest = () =>
    executeScenario('unregistered_version', () => api.simulateUnregisteredVersion(), 'Unregistered Version Test Failed');

  const handleRestoreModel = () =>
    executeScenario('canonical_restore', () => api.resetModelReplacement(), 'Model Restoration Failed');

  const EXPECTED_NEGATIVE_STATUS = {
    model_replacement: 'HASH_MISMATCH',
    tampered_stage1: 'HASH_MISMATCH',
    tampered_stage2: 'HASH_MISMATCH',
    missing_artifact: 'FILE_NOT_FOUND',
    unregistered_version: 'NOT_REGISTERED',
  };

  const expectedNegativeStatus = testResult ? EXPECTED_NEGATIVE_STATUS[testResult.scenario] : undefined;
  const isExpectedNegativeOutcome = Boolean(
    testResult &&
      expectedNegativeStatus &&
      testResult.verified === false &&
      testResult.status === expectedNegativeStatus
  );
  const isUnexpectedOutcome = Boolean(
    testResult &&
      expectedNegativeStatus &&
      !isExpectedNegativeOutcome
  );
  const isRestoredVerified = testResult?.status === 'VERIFIED' && !expectedNegativeStatus;
  const isRestoredUnverified =
    testResult?.action_taken === 'CANONICAL_RESTORED' && testResult?.status !== 'VERIFIED';

  const isStage2Target =
    testResult?.scenario === 'tampered_stage2' ||
    testResult?.model_id === 'iot-ids-attack-classifier';
  const isMissingArtifact =
    testResult?.scenario === 'missing_artifact' || testResult?.status === 'FILE_NOT_FOUND';
  const observedHash = testResult?.observed_hash || testResult?.local_hash || null;
  const registeredHash = testResult?.registered_hash || null;
  const showDigestComparison = Boolean(!isMissingArtifact && (registeredHash || observedHash));

  const getScenarioHeading = () => {
    if (!testResult) return '';
    if (testResult.scenario === 'unregistered_version') {
      return `REJECTED: NOT_REGISTERED (${testResult.version || 'v9.9.9'})`;
    }
    if (testResult.scenario === 'missing_artifact') {
      return 'REJECTED: FILE_NOT_FOUND (Stage 1 Artifact)';
    }
    if (testResult.scenario === 'tampered_stage2') {
      return 'STAGE 2 MODEL REPLACEMENT DETECTED';
    }
    return 'SIMULATED MODEL REPLACEMENT DETECTED';
  };

  const getExpectedInferencePolicy = () => {
    if (!testResult) return '';
    if (isStage2Target) {
      return 'Hierarchical Inference: DISABLED (HTTP 503 Fail-Closed) — Expected Policy | Direct Stage 1 /predict remains independent if loaded | Automatic Binary Fallback: NOT PERMITTED';
    }
    return 'Binary & Hierarchical Inference: DISABLED (HTTP 503 Fail-Closed) — Expected Policy | Automatic Binary Fallback: NOT PERMITTED';
  };

  return (
    <div className="security-testing-page" data-testid="security-testing-card">
      <div className="console-section-header">
        <div>
          <h2 className="console-title">Security Testing Console</h2>
          <p className="console-subtitle">
            Controlled fail-closed verification scenarios using ephemeral candidate copies.
          </p>
        </div>
        <span className="badge badge-warning">Controlled Simulation</span>
      </div>

      <div className="alert-box info" style={{ marginBottom: '1.25rem' }}>
        <strong>Simulation Boundary:</strong> Tests operate on ephemeral temporary copies or nonexistent temp paths only. Canonical artifacts (
        <code>ml/artifacts/ids_model.joblib</code> and <code>attack_classifier.joblib</code>) remain unmodified.
      </div>

      {testError && (
        <div className="alert-box danger" data-testid="test-error-panel" style={{ marginBottom: '1.25rem' }}>
          <strong>Security Test Error:</strong> {testError}
        </div>
      )}

      {/* 3. Negative Security Scenarios & 4. Execution Telemetry */}
      <div className="console-grid-2col" style={{ marginBottom: '1.25rem' }}>
        {/* Left: Negative Security Scenarios (4 Controls) */}
        <div className="console-card" data-testid="negative-scenarios-section">
          <div className="card-header">
            <h3 className="card-title">Negative Security Scenarios</h3>
            <span className="badge badge-secondary">Fail-Closed Gate</span>
          </div>

          <div className="test-actions-stack">
            <div className="test-action-item">
              <div>
                <strong>1. Stage 1 Model Replacement</strong>
                <p className="text-secondary font-xs">
                  Target: <code>iot-ids-rf</code> (Stage 1). Mutates an ephemeral copy to verify <code>HASH_MISMATCH</code> rejection.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-danger"
                onClick={handleRunReplacementTest}
                disabled={isRunningTest}
                data-testid="simulate-replacement-btn"
              >
                <Icon name="alertTriangle" size={15} />
                <span>{activeScenarioKey === 'tampered_stage1' ? 'Executing...' : 'Run Stage 1 Replacement'}</span>
              </button>
            </div>

            <div className="test-action-item" style={{ marginTop: '0.75rem' }}>
              <div>
                <strong>2. Stage 2 Model Replacement</strong>
                <p className="text-secondary font-xs">
                  Target: <code>iot-ids-attack-classifier</code> (Stage 2). Verifies <code>HASH_MISMATCH</code> blocks hierarchical inference and forbids binary fallback.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-danger"
                onClick={handleRunStage2ReplacementTest}
                disabled={isRunningTest}
                data-testid="simulate-stage2-replacement-btn"
              >
                <Icon name="alertTriangle" size={15} />
                <span>{activeScenarioKey === 'tampered_stage2' ? 'Executing...' : 'Run Stage 2 Replacement'}</span>
              </button>
            </div>

            <div className="test-action-item" style={{ marginTop: '0.75rem' }}>
              <div>
                <strong>3. Missing Model Artifact</strong>
                <p className="text-secondary font-xs">
                  Target: <code>iot-ids-rf</code> (Stage 1). Evaluates a nonexistent temporary path to verify <code>FILE_NOT_FOUND</code> rejection.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-warning"
                onClick={handleRunMissingArtifactTest}
                disabled={isRunningTest}
                data-testid="simulate-missing-artifact-btn"
              >
                <Icon name="alertTriangle" size={15} />
                <span>{activeScenarioKey === 'missing_artifact' ? 'Checking...' : 'Test Missing Artifact'}</span>
              </button>
            </div>

            <div className="test-action-item" style={{ marginTop: '0.75rem' }}>
              <div>
                <strong>4. Unregistered Version Rejection</strong>
                <p className="text-secondary font-xs">
                  Target: <code>iot-ids-rf:v9.9.9</code>. Evaluates unregistered candidate version against <code>ModelRegistry.sol</code>.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-warning"
                onClick={handleRunUnregisteredVersionTest}
                disabled={isRunningTest}
                data-testid="simulate-unregistered-btn"
              >
                <Icon name="shield" size={15} />
                <span>{activeScenarioKey === 'unregistered_version' ? 'Querying...' : 'Test Unregistered (v9.9.9)'}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right: 4. Execution Telemetry */}
        <div className="console-card" data-testid="security-test-results">
          <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h3 className="card-title">Execution Telemetry</h3>
            {testResult && showDigestComparison && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowFullHashes(!showFullHashes)}
              >
                {showFullHashes ? 'Short Form' : 'Full 64-Hex'}
              </button>
            )}
          </div>

          {!testResult ? (
            <div className="empty-state-box" style={{ padding: '2.5rem 1.5rem' }}>
              <Icon name="flask" size={24} style={{ color: 'var(--text-muted)', marginBottom: '0.5rem' }} />
              <div style={{ fontWeight: 500 }}>No Security Test Executed</div>
              <p className="text-secondary font-xs" style={{ marginTop: '0.25rem' }}>
                Run a negative scenario to inspect verification evidence, loading gate enforcement, and expected policy.
              </p>
            </div>
          ) : isUnexpectedOutcome ? (
            <div className="alert-box danger" data-testid="unexpected-scenario-outcome">
              <strong>Unexpected Scenario Outcome:</strong>{' '}
              Scenario <code>{testResult.scenario}</code> expected <code>{expectedNegativeStatus}</code> (<code>verified=false</code>),
              but observed <code>{testResult.status}</code> (<code>verified={String(testResult.verified)}</code>).
              <div className="font-xs" style={{ marginTop: '0.4rem' }}>
                Do not treat this result as a passed negative security test. Use <strong>Canonical Recovery</strong> below and inspect backend logs.
              </div>
            </div>
          ) : isExpectedNegativeOutcome ? (
            <div className="tamper-alert-panel alert-box danger" data-testid="tamper-detected-alert">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', marginBottom: '0.75rem', flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <Icon name="alertTriangle" size={16} />
                  <h4 style={{ margin: 0 }}>{getScenarioHeading()}</h4>
                </div>
                <span className="badge badge-verified" data-testid="scenario-execution-badge">
                  Negative Test Passed
                </span>
              </div>

              <div className="font-xs" style={{ marginBottom: '0.75rem', color: 'var(--text-secondary)' }}>
                <strong>Target Model:</strong>{' '}
                <code data-testid="scenario-target-model">
                  {testResult.model_id}:{testResult.version} ({isStage2Target ? 'Stage 2' : 'Stage 1'})
                </code>
              </div>

              {showDigestComparison && (
                <div className="hashes-comparison-grid" data-testid="hash-comparison-box">
                  <div className="hash-column registered">
                    <span className="hash-col-label font-xs text-success">Registered Reference</span>
                    <div className="font-mono font-xs break-all" data-testid="registered-reference-hash" style={{ marginTop: '0.25rem' }}>
                      {showFullHashes
                        ? (registeredHash || 'None (Not Registered)')
                        : registeredHash
                        ? `${registeredHash.slice(0, 20)}...`
                        : 'None'}
                    </div>
                  </div>

                  <div className="hash-inequality" data-testid="mismatch-badge" style={{ color: 'var(--danger)', fontWeight: 600, fontSize: '1.25rem' }}>
                    ≠
                  </div>

                  <div className="hash-column observed">
                    <span className="hash-col-label font-xs text-danger">Observed Candidate</span>
                    <div className="font-mono font-xs break-all" data-testid="observed-candidate-hash" style={{ marginTop: '0.25rem', color: '#fca5a5' }}>
                      {showFullHashes
                        ? (observedHash || 'Unavailable')
                        : observedHash
                        ? `${observedHash.slice(0, 20)}...`
                        : 'Unavailable'}
                    </div>
                  </div>
                </div>
              )}

              <div className="tamper-enforcement-status" style={{ marginTop: '0.75rem', borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: '0.75rem' }}>
                <div><strong>Observed Verification:</strong> <span className="font-mono text-danger" data-testid="scenario-observed-status">{testResult.status}</span></div>
                <div><strong>Loading Gate Enforcement:</strong> <span className="text-danger">{testResult.action_taken || 'MODEL_LOAD_BLOCKED'} (Blocked / Unloaded)</span></div>
                <div><strong>Expected Policy Behavior:</strong> <span className="text-danger" data-testid="scenario-expected-policy">{getExpectedInferencePolicy()}</span></div>
                <div><strong>Inference Probe Status:</strong> <span>Not executed by this button (use Intrusion Detection or API probe to observe HTTP 503).</span></div>
                <div><strong>Required Recovery:</strong> <span>Use <strong>Canonical Recovery</strong> below, then re-verify &amp; load in Security Solution.</span></div>
              </div>

              <div style={{ marginTop: '0.75rem', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                {testResult.message}
              </div>
            </div>
          ) : (
            <div className="empty-state-box" style={{ padding: '1.5rem' }}>
              <div className="font-xs text-secondary">
                Last execution: <strong>{testResult.scenario || 'Canonical Recovery'}</strong> — see Canonical Recovery status below.
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 5. Canonical Recovery (Always Accessible After Telemetry) */}
      <div className="console-card" data-testid="canonical-recovery-section">
        <div className="card-header">
          <h3 className="card-title">Canonical Recovery</h3>
          <span className="badge badge-secondary">Reset &amp; Re-Verify</span>
        </div>

        <div className="test-action-item" style={{ marginBottom: (isRestoredVerified || isRestoredUnverified) ? '1rem' : 0 }}>
          <div>
            <strong>Restore Canonical Models</strong>
            <p className="text-secondary font-xs">
              Target: Both Stage 1 &amp; Stage 2. Confirms canonical disk digests and resets both models to{' '}
              <code>UNVERIFIED / UNLOADED</code> so fresh verification and loading can follow.
            </p>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-success"
              onClick={handleRestoreModel}
              disabled={isRunningTest}
              data-testid="restore-model-btn"
            >
              <Icon name="refresh" size={15} />
              <span>{activeScenarioKey === 'canonical_restore' ? 'Restoring...' : 'Restore Canonical Model'}</span>
            </button>
            {onNavigate && (
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onNavigate('solution')}
                data-testid="recovery-return-solution-btn"
              >
                <Icon name="target" size={15} />
                <span>Return to Security Solution</span>
              </button>
            )}
          </div>
        </div>

        {isRestoredVerified && (
          <div className="alert-box success" data-testid="restored-banner">
            <strong>CANONICAL MODEL RESTORED &amp; VERIFIED:</strong>
            <div className="break-all" style={{ marginTop: '0.25rem' }}>
              Canonical digest verified on-chain: <code>{testResult.canonical_hash}</code>
            </div>
            <div className="font-mono font-xs text-success" style={{ marginTop: '0.5rem' }}>
              MODEL LOADED | INFERENCE AVAILABLE
            </div>
          </div>
        )}

        {isRestoredUnverified && (
          <div className="alert-box warning" data-testid="restored-banner">
            <strong>Canonical Artifacts Restored (Re-Verification Required):</strong>
            <div className="break-all" style={{ marginTop: '0.25rem' }}>
              Stage 1 Canonical SHA-256: <code>{testResult.canonical_hash}</code>
            </div>
            <div className="font-mono font-xs" style={{ marginTop: '0.5rem' }}>
              Stage 1 &amp; Stage 2 Status: UNVERIFIED | Memory: UNLOADED (Return to Security Solution to verify and load both models)
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
