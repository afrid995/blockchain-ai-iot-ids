import React, { useState } from 'react';
import { api } from '../api/client';
import { Icon } from './Icon';

export function SecurityTesting({ onModelStatusRefresh, onAuthorizationInvalidate }) {
  const [isRunningTest, setIsRunningTest] = useState(false);
  const [testResult, setTestResult] = useState(null);
  const [testError, setTestError] = useState(null);
  const [showFullHashes, setShowFullHashes] = useState(false);

  const handleRunReplacementTest = async () => {
    if (onAuthorizationInvalidate) onAuthorizationInvalidate();
    setIsRunningTest(true);
    setTestError(null);
    try {
      const res = await api.simulateModelReplacement();
      setTestResult(res);
      if (onModelStatusRefresh) {
        await onModelStatusRefresh();
      }
    } catch (err) {
      setTestError(`Security Test Execution Failed: ${err.message || 'HTTP Error'}`);
    } finally {
      setIsRunningTest(false);
    }
  };

  const handleRunUnregisteredVersionTest = async () => {
    if (onAuthorizationInvalidate) onAuthorizationInvalidate();
    setIsRunningTest(true);
    setTestError(null);
    try {
      const res = await api.simulateUnregisteredVersion();
      setTestResult(res);
      if (onModelStatusRefresh) {
        await onModelStatusRefresh();
      }
    } catch (err) {
      setTestError(`Unregistered Version Test Failed: ${err.message || 'HTTP Error'}`);
    } finally {
      setIsRunningTest(false);
    }
  };

  const handleRestoreModel = async () => {
    if (onAuthorizationInvalidate) onAuthorizationInvalidate();
    setIsRunningTest(true);
    setTestError(null);
    try {
      const res = await api.resetModelReplacement();
      setTestResult(res);
      if (onModelStatusRefresh) {
        await onModelStatusRefresh();
      }
    } catch (err) {
      setTestError(`Model Restoration Failed: ${err.message || 'HTTP Error'}`);
    } finally {
      setIsRunningTest(false);
    }
  };

  const isTampered = testResult?.status === 'HASH_MISMATCH' || testResult?.status === 'NOT_REGISTERED';
  const isRestoredVerified = testResult?.status === 'VERIFIED';
  const isRestoredUnverified = testResult?.action_taken === 'CANONICAL_RESTORED' && testResult?.status !== 'VERIFIED';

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
        <strong>Simulation Boundary:</strong> Tests operate on ephemeral temporary copies only. Canonical artifacts (
        <code>ml/artifacts/ids_model.joblib</code>) remain unmodified.
      </div>

      {testError && (
        <div className="alert-box danger" data-testid="test-error-panel" style={{ marginBottom: '1.25rem' }}>
          <strong>Security Test Error:</strong> {testError}
        </div>
      )}

      <div className="console-grid-2col">
        {/* Left: Test Execution Controls */}
        <div className="console-card">
          <div className="card-header">
            <h3 className="card-title">Verification Scenarios</h3>
            <span className="badge badge-secondary">Fail-Closed Gate</span>
          </div>

          <div className="test-actions-stack">
            <div className="test-action-item">
              <div>
                <strong>1. Model Replacement Detection</strong>
                <p className="text-secondary font-xs">
                  Mutates an ephemeral copy at byte offset 500 to verify <code>HASH_MISMATCH</code> rejection.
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
                <span>{isRunningTest ? 'Executing...' : 'Run Replacement Test'}</span>
              </button>
            </div>

            <div className="test-action-item" style={{ marginTop: '0.75rem' }}>
              <div>
                <strong>2. Unregistered Version Rejection</strong>
                <p className="text-secondary font-xs">
                  Evaluates candidate version <code>v9.9.9</code> against <code>ModelRegistry.sol</code>.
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
                <span>{isRunningTest ? 'Querying...' : 'Test Unregistered (v9.9.9)'}</span>
              </button>
            </div>

            <div
              className="test-action-item"
              style={{ marginTop: '0.75rem', borderTop: '1px solid var(--border-color)', paddingTop: '1rem' }}
            >
              <div>
                <strong>3. Restore Canonical State</strong>
                <p className="text-secondary font-xs">
                  Purges ephemeral candidates and resets state to canonical artifact (requires re-verification).
                </p>
              </div>
              <button
                type="button"
                className="btn btn-success"
                onClick={handleRestoreModel}
                disabled={isRunningTest}
                data-testid="restore-model-btn"
              >
                <Icon name="refresh" size={15} />
                <span>{isRunningTest ? 'Restoring...' : 'Restore Canonical Model'}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right: Execution Telemetry */}
        <div className="console-card" data-testid="security-test-results">
          <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h3 className="card-title">Execution Telemetry</h3>
            {testResult && (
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
                Run a scenario to inspect hash comparison and fail-closed enforcement.
              </p>
            </div>
          ) : isTampered ? (
            <div className="tamper-alert-panel alert-box danger" data-testid="tamper-detected-alert">
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.75rem' }}>
                <Icon name="alertTriangle" size={16} />
                <h4 style={{ margin: 0 }}>
                  {testResult.scenario === 'unregistered_version'
                    ? 'REJECTED: NOT_REGISTERED (v9.9.9)'
                    : 'SIMULATED MODEL REPLACEMENT DETECTED'}
                </h4>
              </div>

              <div className="hashes-comparison-grid" data-testid="hash-comparison-box">
                <div className="hash-column registered">
                  <span className="hash-col-label font-xs text-success">Registered Reference</span>
                  <div className="font-mono font-xs break-all" data-testid="registered-reference-hash" style={{ marginTop: '0.25rem' }}>
                    {showFullHashes
                      ? (testResult.registered_hash || 'Unavailable')
                      : testResult.registered_hash
                      ? `${testResult.registered_hash.slice(0, 20)}...`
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
                      ? (testResult.observed_hash || testResult.local_hash || 'Unregistered Candidate')
                      : `${(testResult.observed_hash || testResult.local_hash || 'Unregistered Candidate').slice(0, 20)}...`}
                  </div>
                </div>
              </div>

              <div className="tamper-enforcement-status" style={{ marginTop: '0.75rem', borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: '0.75rem' }}>
                <div><strong>Status:</strong> <span className="font-mono text-danger">{testResult.status}</span></div>
                <div><strong>Model Loading:</strong> <span className="text-danger">BLOCKED</span></div>
                <div><strong>Inference:</strong> <span className="text-danger">DISABLED (HTTP 503 Fail-Closed)</span></div>
              </div>

              <div style={{ marginTop: '0.75rem', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                {testResult.message}
              </div>
            </div>
          ) : isRestoredVerified ? (
            <div className="alert-box success" data-testid="restored-banner">
              <strong>CANONICAL MODEL RESTORED &amp; VERIFIED:</strong>
              <div className="break-all" style={{ marginTop: '0.25rem' }}>
                Canonical digest verified on-chain: <code>{testResult.canonical_hash}</code>
              </div>
              <div className="font-mono font-xs text-success" style={{ marginTop: '0.5rem' }}>
                MODEL LOADED | INFERENCE AVAILABLE
              </div>
            </div>
          ) : isRestoredUnverified ? (
            <div className="alert-box warning" data-testid="restored-banner">
              <strong>Canonical Artifact Restored (Re-Verification Required):</strong>
              <div className="break-all" style={{ marginTop: '0.25rem' }}>
                Canonical SHA-256: <code>{testResult.canonical_hash}</code>
              </div>
              <div className="font-mono font-xs" style={{ marginTop: '0.5rem' }}>
                Status: UNVERIFIED | Memory: UNLOADED (Verify and load model to resume inference)
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
