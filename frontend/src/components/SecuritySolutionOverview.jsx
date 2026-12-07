import React, { useState, useEffect, useRef } from 'react';
import { api } from '../api/client';
import { Icon } from './Icon';

/**
 * Security Solution Overview:
 * Operational posture, pre-load cryptographic verification gate,
 * 7-stage lifecycle status, and workspace routing.
 */
export function SecuritySolutionOverview({
  health,
  modelStatus,
  stage2Status,
  isModelLoaded,
  isVerifying,
  onVerify,
  verifyResult,
  verificationError,
  onLoadModel,
  predictionResult,
  onRefreshStatus,
  onNavigate,
}) {
  const [selectedStage, setSelectedStage] = useState('stage1');
  const [localVerifyResults, setLocalVerifyResults] = useState({ stage1: null, stage2: null });
  const [showCryptoFullHashes, setShowCryptoFullHashes] = useState(false);
  const [isVerifyingLocal, setIsVerifyingLocal] = useState(false);
  const verifyReqRef = useRef(0);

  // Clear local cached verification results when backend status resets or detects mismatch
  useEffect(() => {
    if (modelStatus?.verification_status !== 'VERIFIED') {
      verifyReqRef.current += 1;
      setLocalVerifyResults((prev) => ({ ...prev, stage1: null }));
    }
  }, [modelStatus?.verification_status]);

  useEffect(() => {
    if (stage2Status?.verification_status !== 'VERIFIED') {
      verifyReqRef.current += 1;
      setLocalVerifyResults((prev) => ({ ...prev, stage2: null }));
    }
  }, [stage2Status?.verification_status]);

  const isStage1 = selectedStage === 'stage1';
  const activeStatus = isStage1 ? modelStatus : stage2Status;
  const targetModelId = isStage1 ? 'iot-ids-rf' : 'iot-ids-attack-classifier';
  const backendStatusName = activeStatus?.verification_status || 'UNVERIFIED';
  const stageLocalVerify = localVerifyResults[selectedStage];
  const rawActiveVerify =
    (stageLocalVerify && (stageLocalVerify.model_id === targetModelId || stageLocalVerify.model_id === selectedStage)
      ? stageLocalVerify
      : null) ||
    (verifyResult && (verifyResult.model_id === targetModelId || verifyResult.model_id === selectedStage)
      ? verifyResult
      : null);
  // Prevent stale VERIFIED cache from masking an UNVERIFIED or faulted backend status
  const activeVerify =
    rawActiveVerify &&
    (backendStatusName === 'VERIFIED' || rawActiveVerify.status === backendStatusName)
      ? rawActiveVerify
      : null;

  const modelId = isStage1
    ? (modelStatus?.model_id || 'iot-ids-rf')
    : (stage2Status?.model_id || 'iot-ids-attack-classifier');
  const modelVersion = isStage1
    ? (modelStatus?.model_version || 'v1.0.0')
    : (stage2Status?.model_version || 'v1.0.0');
  const algorithm = activeVerify?.algorithm || activeStatus?.algorithm || 'RandomForestClassifier';
  const modelPath = isStage1
    ? (modelStatus?.model_path || 'ml/artifacts/ids_model.joblib')
    : (stage2Status?.model_path || 'ml/artifacts/attack_classifier.joblib');
  const artifactSizeBytes = activeVerify?.artifact_size_bytes ?? activeStatus?.artifact_size_bytes;

  const registeredDigest = activeVerify?.registered_hash || activeStatus?.registered_sha256 || null;
  const observedDigest = activeVerify?.local_hash || activeStatus?.local_sha256 || null;

  const currentVerifyStatus = activeVerify?.status || activeStatus?.verification_status || 'UNVERIFIED';
  const isDigestMatch = Boolean(
    observedDigest && registeredDigest && observedDigest.toLowerCase() === registeredDigest.toLowerCase()
  );
  const isTargetVerified = currentVerifyStatus === 'VERIFIED' && isDigestMatch;
  const isMismatch =
    currentVerifyStatus === 'HASH_MISMATCH' ||
    (Boolean(observedDigest && registeredDigest) &&
      !isDigestMatch &&
      currentVerifyStatus !== 'NOT_REGISTERED' &&
      currentVerifyStatus !== 'UNVERIFIED');
  const isNotRegistered = currentVerifyStatus === 'NOT_REGISTERED';
  const isBlockchainUnavailable = currentVerifyStatus === 'BLOCKCHAIN_UNAVAILABLE';
  const isTargetLoaded = isStage1 ? isModelLoaded : Boolean(stage2Status?.is_loaded);

  const verificationStatus = modelStatus?.verification_status || 'UNVERIFIED';
  const isVerified = verificationStatus === 'VERIFIED';
  const isFailClosed = !isModelLoaded || !isVerified;

  const handleVerifyAuthorized = async () => {
    const requestedStage = selectedStage;
    const reqId = ++verifyReqRef.current;
    setIsVerifyingLocal(true);
    try {
      if (onVerify) {
        const res = await onVerify(requestedStage);
        if (reqId === verifyReqRef.current && res) {
          setLocalVerifyResults((prev) => ({ ...prev, [requestedStage]: res }));
        }
      } else {
        const res = await api.verifyModel(requestedStage);
        if (reqId === verifyReqRef.current) {
          setLocalVerifyResults((prev) => ({ ...prev, [requestedStage]: res }));
          if (onRefreshStatus) await onRefreshStatus();
        }
      }
    } catch {
      // verification error captured by parent or local
    } finally {
      if (reqId === verifyReqRef.current) {
        setIsVerifyingLocal(false);
      }
    }
  };

  const quickRoutes = [
    {
      id: 'detection',
      icon: 'zap',
      title: 'Intrusion Detection',
      meta: 'UNSW-NB15 flow analysis',
      btnLabel: 'Open',
      testId: 'nav-to-detection-btn',
    },
    {
      id: 'model-security',
      icon: 'shield',
      title: 'Model Security',
      meta: 'On-chain provenance ledger',
      btnLabel: 'Open',
      testId: 'nav-to-model-security-btn',
    },
    {
      id: 'security-testing',
      icon: 'flask',
      title: 'Security Testing',
      meta: 'Controlled tamper simulation',
      btnLabel: 'Open',
      testId: 'nav-to-testing-btn',
    },
    {
      id: 'audit',
      icon: 'fileText',
      title: 'Audit Log',
      meta: 'Local SQLite event store',
      btnLabel: 'Open',
      testId: 'nav-to-audit-btn',
    },
    {
      id: 'research-results',
      icon: 'barChart',
      title: 'Research Results',
      meta: 'UNSW-NB15 benchmark metrics',
      btnLabel: 'Open',
      testId: 'nav-to-research-btn',
    },
  ];

  const stage1Ready = Boolean(isModelLoaded && modelStatus?.verification_status === 'VERIFIED');
  const stage2Ready = Boolean(stage2Status?.is_loaded && stage2Status?.verification_status === 'VERIFIED');
  const stage2Faulted = Boolean(
    stage2Status?.verification_status &&
      ['HASH_MISMATCH', 'NOT_REGISTERED', 'BLOCKCHAIN_UNAVAILABLE', 'FILE_NOT_FOUND', 'SYSTEM_ERROR'].includes(
        stage2Status.verification_status
      )
  );
  const permittedInferenceMode = !stage1Ready
    ? 'LOCKED (Verify & Load Stage 1)'
    : stage2Faulted
    ? 'LOCKED / STAGE 2 FAULT (Hierarchical Blocked; Binary Fallback Blocked)'
    : stage2Ready
    ? 'HIERARCHICAL READY (Stage 1 + Stage 2)'
    : 'BINARY READY (Stage 1 Only)';

  return (
    <div className="security-solution-overview" data-testid="solution-overview-page">
      {/* 1. Workspace Title & Security Status */}
      <div className="console-section-header">
        <div>
          <h2 className="console-title">Security Solution &amp; Provenance Gate</h2>
          <p className="console-subtitle" data-testid="security-objective-box">
            Pre-load SHA-256 verification against <code>ModelRegistry.sol</code> with off-chain ML inference.
          </p>
        </div>
        <span className="badge badge-secondary">Scope: Model Authorization</span>
      </div>

      {/* 2. Fail-Closed or Verification Error Alerts */}
      {isFailClosed && (
        <div className="alert-box danger" style={{ marginBottom: '1.25rem' }} data-testid="solution-fail-closed-alert">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <Icon name="lock" size={18} />
            <div>
              <strong>Fail-Closed Gate Active:</strong> Models are unverified or unloaded. Verify against{' '}
              <code>ModelRegistry.sol</code> and load before running inference.
            </div>
          </div>
        </div>
      )}

      {verificationError && (
        <div className="alert-box danger" style={{ marginBottom: '1.25rem' }} data-testid="solution-verification-error">
          <strong>Verification Error:</strong> {verificationError}
        </div>
      )}

      {/* Main Grid: Model Authorization & Authorization Evidence -> Lifecycle & Readiness */}
      <div className="console-grid-2col">
        {/* Left: 3. Model Authorization & 4. Authorization Evidence */}
        <div className="console-card" data-testid="solution-model-trust-card">
          <div className="card-header">
            <h3 className="card-title">Model Authorization</h3>
            <span
              className={`badge ${isTargetVerified ? 'badge-verified' : isMismatch ? 'badge-mismatch' : 'badge-unverified'}`}
              data-testid="solution-model-trust-badge"
            >
              {isTargetVerified ? 'VERIFIED' : isMismatch ? 'HASH_MISMATCH' : isNotRegistered ? 'NOT REGISTERED' : 'UNVERIFIED'}
            </span>
          </div>

          <div className="form-group" style={{ marginBottom: '1rem' }} data-testid="stage-target-selector">
            <div className="toggle-group">
              <button
                type="button"
                className={`btn-toggle ${isStage1 ? 'active' : ''}`}
                onClick={() => setSelectedStage('stage1')}
                data-testid="target-stage1-btn"
              >
                Stage 1: Binary IDS (iot-ids-rf)
              </button>
              <button
                type="button"
                className={`btn-toggle ${!isStage1 ? 'active' : ''}`}
                onClick={() => setSelectedStage('stage2')}
                data-testid="target-stage2-btn"
              >
                Stage 2: Multiclass (iot-ids-attack-classifier)
              </button>
            </div>
          </div>

          <div className="flow-spec-card" style={{ marginBottom: '1rem' }}>
            <div className="flow-spec-header">
              <span>Artifact Information</span>
              <span className="font-mono font-xs text-secondary">{modelId}:{modelVersion}</span>
            </div>
            <div className="flow-spec-grid">
              <div className="spec-item">
                <span className="spec-label">Model ID</span>
                <span className="spec-val font-mono">{modelId}</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Version</span>
                <span className="spec-val font-mono">{modelVersion}</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Algorithm</span>
                <span className="spec-val font-mono">{algorithm}</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Artifact Path</span>
                <span className="spec-val font-mono font-xs break-all">{modelPath}</span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Artifact Size</span>
                <span className="spec-val font-mono font-xs">
                  {artifactSizeBytes != null
                    ? `${Number(artifactSizeBytes).toLocaleString()} bytes (${Math.round(artifactSizeBytes / 1024)} KB)`
                    : 'Unavailable'}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Execution Plane</span>
                <span className="spec-val font-mono font-xs" style={{ color: isTargetLoaded ? 'var(--success)' : 'var(--danger)' }}>
                  {isTargetLoaded ? 'LOADED (Active Memory)' : 'UNLOADED (Locked Fail-Closed)'}
                </span>
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.75rem', marginBottom: '1rem', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleVerifyAuthorized}
              disabled={isVerifying || isVerifyingLocal}
              data-testid="solution-verify-btn"
              style={{ flex: 1, minWidth: '180px' }}
            >
              <Icon name="shieldCheck" size={15} />
              <span>{isVerifying || isVerifyingLocal ? 'Verifying...' : isTargetVerified ? 'VERIFIED' : 'VERIFY AUTHORIZED MODEL'}</span>
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => (onLoadModel ? onLoadModel(selectedStage) : api.loadModel(selectedStage))}
              disabled={!isTargetVerified || isTargetLoaded}
              data-testid="solution-load-btn"
              style={{ flex: 1, minWidth: '180px' }}
              title={!isTargetVerified ? 'Verify model before loading' : isTargetLoaded ? 'Model loaded' : 'Load verified model into memory'}
            >
              <Icon name={isTargetLoaded ? 'check' : 'download'} size={15} />
              <span>{isTargetLoaded ? 'MODEL LOADED & ACTIVE' : 'LOAD MODEL'}</span>
            </button>
          </div>

          {/* 4. Authorization Evidence */}
          <div
            className={`decision-panel ${isTargetVerified ? 'verified' : isMismatch ? 'mismatch' : isNotRegistered ? 'not-registered' : isBlockchainUnavailable ? 'blocked' : 'unverified'}`}
            data-testid="solution-decision-panel"
          >
            <div className="decision-header">
              <Icon
                name={isTargetVerified ? 'check' : isMismatch || isBlockchainUnavailable ? 'alertTriangle' : 'shield'}
                size={15}
              />
              <strong className="decision-verdict">
                {isTargetVerified
                  ? 'VERIFIED — MODEL LOAD AUTHORIZED'
                  : isMismatch
                  ? 'HASH_MISMATCH — MODEL LOAD BLOCKED (FAIL-CLOSED)'
                  : isNotRegistered
                  ? 'NOT_REGISTERED — MODEL LOAD BLOCKED'
                  : isBlockchainUnavailable
                  ? 'BLOCKCHAIN_UNAVAILABLE — MODEL LOAD BLOCKED (FAIL-CLOSED)'
                  : 'UNVERIFIED — RUN VERIFICATION'}
              </strong>
            </div>
            <div className="decision-causal-flow" data-testid="decision-causal-flow">
              {isTargetVerified ? (
                <>
                  {modelId}:{modelVersion} digest matched ({registeredDigest ? registeredDigest.slice(0, 16) : ''}...) →{' '}
                  <strong>VERIFIED</strong> → Load authorized
                </>
              ) : isMismatch ? (
                <>
                  Observed SHA-256 differs from on-chain digest → <strong>HASH_MISMATCH</strong> → Load blocked
                </>
              ) : isNotRegistered ? (
                <>
                  Model not found in registry → <strong>NOT_REGISTERED</strong> → Load blocked
                </>
              ) : isBlockchainUnavailable ? (
                <>
                  EVM RPC unreachable → <strong>BLOCKCHAIN_UNAVAILABLE</strong> → Load blocked
                </>
              ) : (
                <>
                  Artifact awaiting cryptographic check → <strong>UNVERIFIED</strong> → Verify before loading
                </>
              )}
            </div>
          </div>

          {/* Concise Digest Evidence + Shortcut to Model Security */}
          <div className="evidence-panel" style={{ marginTop: '1rem' }} data-testid="solution-crypto-panel">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem', flexWrap: 'wrap', gap: '0.5rem' }}>
              <strong style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>Authorization Digest Status</strong>
              <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm font-xs"
                  onClick={() => setShowCryptoFullHashes(!showCryptoFullHashes)}
                  data-testid="crypto-toggle-hash-btn"
                >
                  {showCryptoFullHashes ? 'Short Form' : 'Full 64-Hex'}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm font-xs"
                  onClick={() => onNavigate && onNavigate('model-security', selectedStage)}
                  data-testid="solution-inspect-model-security-btn"
                >
                  <Icon name="shield" size={12} />
                  <span>Full Evidence in Model Security</span>
                </button>
              </div>
            </div>

            <div className="crypto-hash-block">
              <div className="hashes-comparison-grid" data-testid="solution-hash-comparison">
                <div className="hash-column">
                  <span className="hash-col-label font-xs text-muted">Observed Disk SHA-256</span>
                  <div
                    className="font-mono font-xs text-primary break-all"
                    style={{ marginTop: '0.25rem' }}
                    data-testid="crypto-observed-hash"
                    title={observedDigest || 'Unavailable'}
                  >
                    {observedDigest
                      ? (showCryptoFullHashes ? observedDigest : `${observedDigest.slice(0, 16)}...${observedDigest.slice(-8)}`)
                      : 'Unavailable'}
                  </div>
                </div>

                <div style={{ textAlign: 'center', padding: '0 0.5rem' }}>
                  <span style={{ fontSize: '1.25rem', fontWeight: 600, color: isDigestMatch ? 'var(--success)' : observedDigest && registeredDigest ? 'var(--danger)' : 'var(--text-muted)' }}>
                    {isDigestMatch ? '=' : observedDigest && registeredDigest ? '≠' : '?'}
                  </span>
                </div>

                <div className="hash-column">
                  <span className="hash-col-label font-xs text-muted">On-Chain Registered SHA-256</span>
                  <div
                    className="font-mono font-xs text-success break-all"
                    style={{ marginTop: '0.25rem' }}
                    data-testid="crypto-registered-hash"
                    title={registeredDigest || 'Unavailable'}
                  >
                    {registeredDigest
                      ? (showCryptoFullHashes ? registeredDigest : `${registeredDigest.slice(0, 16)}...${registeredDigest.slice(-8)}`)
                      : 'Unavailable'}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Right: 5. Secure Model Lifecycle, 6. Inference Pipeline Readiness & 7. Workspace Shortcuts */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {/* 5. 7-Stage Gate Lifecycle */}
          <div className="console-card" data-testid="solution-lifecycle-tracker">
            <div className="card-header">
              <h3 className="card-title">Secure Model Lifecycle</h3>
              <span className="badge badge-secondary">7-Stage Gate</span>
            </div>

            <div className="lifecycle-steps-grid">
              <div className="lifecycle-step-card">
                <span className="font-xs text-muted">1. Artifact</span>
                <span className={`lifecycle-pill ${observedDigest || activeStatus?.model_path ? 'passed' : 'pending'}`}>
                  {observedDigest || activeStatus?.model_path ? 'Passed' : 'Pending'}
                </span>
              </div>
              <div className="lifecycle-step-card">
                <span className="font-xs text-muted">2. SHA-256</span>
                <span className={`lifecycle-pill ${observedDigest ? 'passed' : 'pending'}`}>
                  {observedDigest ? 'Passed' : 'Pending'}
                </span>
              </div>
              <div className="lifecycle-step-card">
                <span className="font-xs text-muted">3. Registry</span>
                <span className={`lifecycle-pill ${registeredDigest ? 'passed' : isBlockchainUnavailable || isNotRegistered ? 'failed' : 'pending'}`}>
                  {registeredDigest ? 'Passed' : isBlockchainUnavailable ? 'Unavailable' : isNotRegistered ? 'Missing' : 'Pending'}
                </span>
              </div>
              <div className="lifecycle-step-card">
                <span className="font-xs text-muted">4. Compare</span>
                <span className={`lifecycle-pill ${observedDigest && registeredDigest ? (isDigestMatch ? 'passed' : 'failed') : isBlockchainUnavailable ? 'blocked' : 'pending'}`}>
                  {observedDigest && registeredDigest ? (isDigestMatch ? 'Match' : 'Mismatch') : isBlockchainUnavailable ? 'Blocked' : 'Pending'}
                </span>
              </div>
              <div className="lifecycle-step-card">
                <span className="font-xs text-muted">5. Decision</span>
                <span className={`lifecycle-pill ${isTargetVerified ? 'passed' : isMismatch || isNotRegistered || isBlockchainUnavailable ? 'failed' : 'pending'}`}>
                  {isTargetVerified ? 'Verified' : isMismatch || isNotRegistered || isBlockchainUnavailable ? 'Rejected' : 'Pending'}
                </span>
              </div>
              <div className="lifecycle-step-card">
                <span className="font-xs text-muted">6. Load Gate</span>
                <span className={`lifecycle-pill ${isTargetVerified ? 'passed' : isMismatch || isNotRegistered || isBlockchainUnavailable ? 'blocked' : 'pending'}`}>
                  {isTargetVerified ? 'Authorized' : isMismatch || isNotRegistered || isBlockchainUnavailable ? 'Blocked' : 'Pending'}
                </span>
              </div>
              <div className="lifecycle-step-card">
                <span className="font-xs text-muted">7. IDS State</span>
                <span className={`lifecycle-pill ${isTargetVerified && isTargetLoaded ? 'passed' : isMismatch || isNotRegistered || isBlockchainUnavailable ? 'blocked' : 'pending'}`}>
                  {isTargetVerified && isTargetLoaded ? 'Ready' : isMismatch || isNotRegistered || isBlockchainUnavailable ? 'Locked' : 'Unloaded'}
                </span>
              </div>
            </div>
          </div>

          {/* 6. Inference Pipeline Readiness */}
          <div className="console-card" data-testid="pipeline-tracker">
            <div className="card-header">
              <h3 className="card-title">Inference Pipeline Readiness</h3>
              <span className="badge badge-secondary">0 Per-Flow EVM Queries</span>
            </div>
            <div className="security-state-box">
              <div className="security-state-row">
                <span className="state-label">Stage 1 Readiness</span>
                <strong style={{ color: stage1Ready ? 'var(--success)' : 'var(--warning)' }} data-testid="pipeline-stage1-readiness">
                  {stage1Ready ? 'VERIFIED & LOADED' : `${modelStatus?.verification_status || 'UNVERIFIED'} (${isModelLoaded ? 'LOADED' : 'UNLOADED'})`}
                </strong>
              </div>
              <div className="security-state-row">
                <span className="state-label">Stage 2 Readiness</span>
                <strong style={{ color: stage2Ready ? 'var(--success)' : stage2Faulted ? 'var(--danger)' : 'var(--warning)' }} data-testid="pipeline-stage2-readiness">
                  {stage2Ready ? 'VERIFIED & LOADED' : `${stage2Status?.verification_status || 'UNVERIFIED'} (${stage2Status?.is_loaded ? 'LOADED' : 'UNLOADED'})`}
                </strong>
              </div>
              <div className="security-state-row">
                <span className="state-label">Permitted Inference Mode</span>
                <strong style={{ color: stage1Ready && !stage2Faulted ? 'var(--accent-blue)' : 'var(--danger)' }} data-testid="pipeline-permitted-mode">
                  {permittedInferenceMode}
                </strong>
              </div>
              <div className="security-state-row">
                <span className="state-label">Latest Inference / Advisory</span>
                <span className="font-xs text-secondary">
                  {predictionResult
                    ? `${predictionResult.stage1_prediction || predictionResult.prediction} (${predictionResult.advisory_recommendation?.investigation_priority || 'Low'} Priority) — see Intrusion Detection`
                    : 'Run & inspect flows in Intrusion Detection'}
                </span>
              </div>
            </div>
          </div>

          {/* 7. Workspace Shortcuts */}
          <div className="console-card" data-testid="solution-security-state-panel">
            <div className="card-header">
              <h3 className="card-title">Workspace Shortcuts</h3>
              <span className="badge badge-secondary">Console Navigation</span>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
              {quickRoutes.map((route) => (
                <button
                  key={route.id}
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onNavigate && onNavigate(route.id, route.id === 'model-security' ? selectedStage : null)}
                  data-testid={route.testId}
                  title={route.meta}
                >
                  <Icon name={route.icon} size={14} />
                  <span>{route.title}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
