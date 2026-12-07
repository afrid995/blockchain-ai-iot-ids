import React, { useState, useEffect } from 'react';
import { Icon } from './Icon';

export function ModelSecurity({
  modelStatus,
  stage2Status,
  isVerifying,
  onVerify,
  verifyResult,
  onLoadModel,
  isModelLoaded,
  verificationError,
  initialStage = 'stage1',
}) {
  const [showFullHashes, setShowFullHashes] = useState(false);
  const [selectedTarget, setSelectedTarget] = useState(initialStage || 'stage1');
  const [copiedField, setCopiedField] = useState(null);

  useEffect(() => {
    if (initialStage === 'stage1' || initialStage === 'stage2') {
      setSelectedTarget(initialStage);
    }
  }, [initialStage]);

  const isStage1 = selectedTarget === 'stage1';
  const activeStatus = isStage1 ? modelStatus : stage2Status;
  const targetModelId = isStage1 ? 'iot-ids-rf' : 'iot-ids-attack-classifier';
  const backendVStatus = activeStatus?.verification_status || 'UNVERIFIED';
  const rawMatchingVerify =
    verifyResult && (verifyResult.model_id === targetModelId || verifyResult.model_id === selectedTarget)
      ? verifyResult
      : null;
  const matchingVerifyResult =
    rawMatchingVerify && (backendVStatus === 'VERIFIED' || rawMatchingVerify.status === backendVStatus)
      ? rawMatchingVerify
      : null;

  const modelId = isStage1 ? (modelStatus?.model_id || 'iot-ids-rf') : (stage2Status?.model_id || 'iot-ids-attack-classifier');
  const modelVersion = isStage1 ? (modelStatus?.model_version || 'v1.0.0') : (stage2Status?.model_version || 'v1.0.0');
  const algorithm = matchingVerifyResult?.algorithm || activeStatus?.algorithm || 'RandomForestClassifier';
  const artifactPath = isStage1
    ? (modelStatus?.model_path || 'ml/artifacts/ids_model.joblib')
    : (stage2Status?.model_path || 'ml/artifacts/attack_classifier.joblib');
  const artifactSize = matchingVerifyResult?.artifact_size_bytes ?? activeStatus?.artifact_size_bytes;
  const contractAddress = matchingVerifyResult?.contract_address || activeStatus?.contract_address || 'Unavailable';
  const registrant = matchingVerifyResult?.registrant || activeStatus?.registrant || 'Unavailable';
  const registeredAt = matchingVerifyResult?.registered_at || activeStatus?.registered_at;
  const formattedDate = registeredAt ? new Date(registeredAt * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : 'Unavailable';

  const localSha = matchingVerifyResult?.local_hash || activeStatus?.local_sha256 || null;
  const registeredSha = matchingVerifyResult?.registered_hash || activeStatus?.registered_sha256 || null;

  const vStatus = matchingVerifyResult?.status || activeStatus?.verification_status || 'UNVERIFIED';
  const isVerified = vStatus === 'VERIFIED';
  const isFailed = vStatus === 'HASH_MISMATCH' || vStatus === 'NOT_REGISTERED' || vStatus === 'BLOCKCHAIN_UNAVAILABLE';
  const effectiveLoaded = (isStage1 ? isModelLoaded : Boolean(stage2Status?.is_loaded)) && isVerified;

  const handleVerifyClick = async () => {
    if (onVerify) {
      await onVerify(selectedTarget);
    }
  };

  const handleCopy = async (key, value) => {
    if (!value || value === 'Unavailable') return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(key);
      setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // Clipboard unavailable in test/non-HTTPS contexts
    }
  };

  return (
    <div className="model-security-page" data-testid="model-provenance-card">
      <div className="console-section-header">
        <div>
          <h2 className="console-title">Model Security &amp; Blockchain Provenance</h2>
          <p className="console-subtitle">
            Artifact integrity verification and on-chain digest comparison against <code>ModelRegistry.sol</code>.
          </p>
        </div>
        <div>
          <span
            className={`badge ${isVerified ? 'badge-verified' : isFailed ? 'badge-mismatch' : 'badge-unverified'}`}
            data-testid="status-badge"
            style={{ fontSize: '0.82rem', padding: '0.4rem 0.8rem' }}
          >
            {isVerified ? 'Verified' : isFailed ? (vStatus === 'HASH_MISMATCH' ? 'Hash Mismatch' : vStatus) : 'Unverified'}
          </span>
        </div>
      </div>

      {verificationError && (
        <div className="alert-box danger" data-testid="verification-error-banner" style={{ marginBottom: '1.25rem' }}>
          <strong>Verification Fault:</strong> {verificationError}
        </div>
      )}

      <div className="console-grid-2col">
        {/* Left: Target Model Governance */}
        <div className="console-card">
          <div className="card-header">
            <h3 className="card-title">Target Model Governance</h3>
            <span className="badge badge-secondary">Control-Plane Gate</span>
          </div>

          <div className="form-group" style={{ marginBottom: '1rem' }}>
            <div className="toggle-group">
              <button
                type="button"
                className={`btn-toggle ${isStage1 ? 'active' : ''}`}
                onClick={() => setSelectedTarget('stage1')}
                data-testid="target-stage1-btn"
              >
                Stage 1: Binary IDS (iot-ids-rf)
              </button>
              <button
                type="button"
                className={`btn-toggle ${!isStage1 ? 'active' : ''}`}
                onClick={() => setSelectedTarget('stage2')}
                data-testid="target-stage2-btn"
              >
                Stage 2: Multiclass (iot-ids-attack-classifier)
              </button>
            </div>
          </div>

          <div className="model-provenance-grid">
            <div className="provenance-metric">
              <span className="metric-label">Model Identifier</span>
              <span className="metric-value font-mono" data-testid="model-id">{modelId}</span>
            </div>
            <div className="provenance-metric">
              <span className="metric-label">Registered Version</span>
              <span className="metric-value font-mono" data-testid="model-version">{modelVersion}</span>
            </div>
            <div className="provenance-metric">
              <span className="metric-label">Algorithm</span>
              <span className="metric-value font-mono" data-testid="model-algorithm">{algorithm}</span>
            </div>
            <div className="provenance-metric">
              <span className="metric-label">Artifact Size</span>
              <span className="metric-value font-mono font-xs">
                {artifactSize != null ? `${Number(artifactSize).toLocaleString('en-US')} bytes` : 'Unavailable'}
              </span>
            </div>
            <div className="provenance-metric provenance-metric-full">
              <span className="metric-label">Binary Path</span>
              <span className="metric-value font-mono font-xs break-all">{artifactPath}</span>
            </div>
            <div className="provenance-metric provenance-metric-full">
              <span className="metric-label">Registry Contract</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', minWidth: 0 }}>
                <span className="metric-value font-mono font-xs break-all">{contractAddress}</span>
                {contractAddress !== 'Unavailable' && (
                  <button
                    type="button"
                    className="btn-icon-copy"
                    onClick={() => handleCopy('contract', contractAddress)}
                    title="Copy contract address"
                    aria-label="Copy contract address"
                  >
                    <Icon name={copiedField === 'contract' ? 'check' : 'copy'} size={13} />
                  </button>
                )}
              </div>
            </div>
            <div className="provenance-metric provenance-metric-full">
              <span className="metric-label">Registrant Address</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', minWidth: 0 }}>
                <span className="metric-value font-mono font-xs text-secondary break-all">{registrant}</span>
                {registrant !== 'Unavailable' && (
                  <button
                    type="button"
                    className="btn-icon-copy"
                    onClick={() => handleCopy('registrant', registrant)}
                    title="Copy registrant address"
                    aria-label="Copy registrant address"
                  >
                    <Icon name={copiedField === 'registrant' ? 'check' : 'copy'} size={13} />
                  </button>
                )}
              </div>
            </div>
            <div className="provenance-metric provenance-metric-full">
              <span className="metric-label">Registration Timestamp</span>
              <span className="metric-value font-mono font-xs text-secondary">{formattedDate}</span>
            </div>
            <div className="provenance-metric provenance-metric-full">
              <span className="metric-label">Registration Status</span>
              <span className="metric-value font-mono font-xs" data-testid="registration-status">
                {vStatus === 'NOT_REGISTERED'
                  ? 'NOT_REGISTERED'
                  : vStatus === 'BLOCKCHAIN_UNAVAILABLE'
                  ? 'BLOCKCHAIN_UNAVAILABLE'
                  : registeredSha || registeredAt
                  ? 'REGISTERED (ModelRegistry.sol)'
                  : 'Awaiting Verification Check'}
              </span>
            </div>
          </div>

          <div className="security-state-box" style={{ marginTop: '1rem' }}>
            <div className="security-state-row">
              <span className="state-label">Cryptographic Verification</span>
              <strong style={{ color: isVerified ? 'var(--success)' : isFailed ? 'var(--danger)' : 'var(--warning)' }}>
                {vStatus}
              </strong>
            </div>
            <div className="security-state-row">
              <span className="state-label">Engine Memory State</span>
              <strong style={{ color: effectiveLoaded ? 'var(--success)' : 'var(--danger)' }}>
                {effectiveLoaded ? 'LOADED (Active in Memory)' : 'UNLOADED (Fail-Closed)'}
              </strong>
            </div>
            <div className="security-state-row">
              <span className="state-label">Inference Gate</span>
              <strong style={{ color: effectiveLoaded ? 'var(--success)' : 'var(--danger)' }}>
                {effectiveLoaded ? 'Inference Enabled' : 'Inference Locked'}
              </strong>
            </div>
          </div>

          <div className="model-actions-row" style={{ marginTop: '1rem', display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleVerifyClick}
              disabled={isVerifying}
              data-testid="verify-btn"
            >
              <Icon name="shieldCheck" size={15} />
              <span>{isVerifying ? 'Verifying Against EVM...' : 'VERIFY MODEL'}</span>
            </button>

            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => onLoadModel && onLoadModel(selectedTarget)}
              disabled={!isVerified || effectiveLoaded}
              data-testid="load-model-btn"
              title={!isVerified ? 'Model verification required before loading' : effectiveLoaded ? 'Model already loaded' : 'Load verified model into memory'}
            >
              <Icon name={effectiveLoaded ? 'check' : 'download'} size={15} />
              <span>{effectiveLoaded ? 'MODEL READY' : 'LOAD MODEL'}</span>
            </button>
          </div>
        </div>

        {/* Right: Cryptographic Dual Hash Verification */}
        <div className="console-card">
          <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h3 className="card-title">SHA-256 Digest Comparison</h3>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setShowFullHashes(!showFullHashes)}
              data-testid="toggle-hash-format-btn"
            >
              {showFullHashes ? 'Short Form' : 'Full 64-Hex'}
            </button>
          </div>

          <div className="hash-comparison-panel" data-testid="hash-comparison-box">
            <div className="hash-row-card">
              <div className="hash-header-row">
                <span className="hash-title">Local Disk Artifact SHA-256</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <span className="badge badge-secondary">Off-Chain Binary</span>
                  {localSha && (
                    <button
                      type="button"
                      className="btn-icon-copy"
                      onClick={() => handleCopy('localSha', localSha)}
                      title="Copy local SHA-256"
                      aria-label="Copy local SHA-256"
                    >
                      <Icon name={copiedField === 'localSha' ? 'check' : 'copy'} size={13} />
                    </button>
                  )}
                </div>
              </div>
              <div className="font-mono font-xs hash-string break-all" data-testid="local-hash">
                {localSha ? (showFullHashes ? localSha : `${localSha.slice(0, 24)}...${localSha.slice(-8)}`) : 'Unavailable'}
              </div>
            </div>

            <div className="hash-row-card" style={{ marginTop: '0.75rem' }}>
              <div className="hash-header-row">
                <span className="hash-title">Blockchain Registered SHA-256</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <span className="badge badge-success">ModelRegistry.sol</span>
                  {registeredSha && (
                    <button
                      type="button"
                      className="btn-icon-copy"
                      onClick={() => handleCopy('registeredSha', registeredSha)}
                      title="Copy registered SHA-256"
                      aria-label="Copy registered SHA-256"
                    >
                      <Icon name={copiedField === 'registeredSha' ? 'check' : 'copy'} size={13} />
                    </button>
                  )}
                </div>
              </div>
              <div className="font-mono font-xs hash-string text-success break-all" data-testid="registered-hash">
                {registeredSha ? (showFullHashes ? registeredSha : `${registeredSha.slice(0, 24)}...${registeredSha.slice(-8)}`) : 'Unavailable'}
              </div>
            </div>

            <div className="verification-verdict-box" style={{ marginTop: '1rem' }}>
              {isVerified ? (
                <div className="alert-box success" data-testid="verified-success-box">
                  <strong>Provenance Confirmed:</strong> Local artifact SHA-256 matches on-chain digest.
                  <div className="font-xs" style={{ marginTop: '0.25rem' }}>
                    {effectiveLoaded ? 'Loaded (Inference Enabled)' : 'Verified (Unloaded)'} — Latency:{' '}
                    {activeStatus?.read_latency_ms != null
                      ? `${activeStatus.read_latency_ms.toFixed(2)} ms`
                      : matchingVerifyResult?.verification_latency_ms != null
                      ? `${matchingVerifyResult.verification_latency_ms.toFixed(2)} ms`
                      : 'N/A'}
                  </div>
                </div>
              ) : isFailed ? (
                <div className="alert-box danger" data-testid="verified-mismatch-box">
                  <strong>Verification Gate Engaged:</strong> Verification Failed ({matchingVerifyResult?.status || vStatus}).
                  <div className="font-xs" style={{ marginTop: '0.25rem' }}>
                    Unloaded (Inference Blocked) — Artifact does not match on-chain registered digest.
                  </div>
                </div>
              ) : (
                <div className="alert-box warning">
                  <strong>Unverified Artifact:</strong> Pending cryptographic check against EVM registry.
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
