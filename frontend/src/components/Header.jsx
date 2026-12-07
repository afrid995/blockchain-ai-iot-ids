import React from 'react';
import { Icon } from './Icon';
import { deriveEngineReadiness } from '../utils/engineReadiness';

export function Header({ health, modelStatus, stage2Status, isRefreshing, onRefresh }) {
  const isBlockchainConnected = health?.blockchain_status === 'connected';
  const isModelLoaded = Boolean(modelStatus?.is_loaded ?? (health?.model_status === 'loaded'));
  const verificationStatus = modelStatus?.verification_status || 'UNVERIFIED';
  const readiness = deriveEngineReadiness(health, modelStatus, stage2Status);

  const getVerificationBadgeClass = () => {
    if (verificationStatus === 'VERIFIED') return 'badge-verified';
    if (verificationStatus === 'HASH_MISMATCH') return 'badge-mismatch';
    if (verificationStatus === 'BLOCKCHAIN_UNAVAILABLE') return 'badge-danger';
    return 'badge-unverified';
  };

  const isStage2Loaded = Boolean(stage2Status?.is_loaded);
  const activeModelSummary =
    readiness.code === 'HIERARCHICAL_READY'
      ? `Stage 1 (${modelStatus?.model_id || 'iot-ids-rf'}:${modelStatus?.model_version || 'v1.0.0'}) + Stage 2 (${stage2Status?.model_id || 'iot-ids-attack-classifier'}:${stage2Status?.model_version || 'v1.0.0'})`
      : isStage2Loaded && isModelLoaded
      ? `Stage 1 (${modelStatus?.model_id || 'iot-ids-rf'}) + Stage 2 (${stage2Status?.model_id || 'iot-ids-attack-classifier'})`
      : readiness.code === 'STAGE2_FAULT'
      ? `Stage 1 (${modelStatus?.model_id || 'iot-ids-rf'}:${modelStatus?.model_version || 'v1.0.0'}) | Stage 2: ${stage2Status?.verification_status || 'FAULT'}`
      : `Stage 1: ${modelStatus?.model_id || 'iot-ids-rf'}:${modelStatus?.model_version || 'v1.0.0'}`;

  return (
    <header className="app-header">
      <div className="container header-content">
        <div className="brand-group">
          <div className="brand-title">
            <Icon name="shieldCheck" size={18} className="brand-icon-svg" />
            <span>Blockchain-Backed IoT Intrusion Detection</span>
            <span className="console-tag">SOC Console</span>
          </div>
          <div className="brand-meta" data-testid="header-active-models">
            {isModelLoaded ? 'Active Models:' : 'Configured Model:'} <code className="font-mono">{activeModelSummary}</code>
          </div>
        </div>

        <div className="health-pills" data-testid="header-telemetry">
          <div className="health-pill" title="Cryptographic Model Provenance Verification Status">
            <span className={`dot ${verificationStatus === 'VERIFIED' ? 'online' : verificationStatus === 'HASH_MISMATCH' ? 'offline' : 'warning'}`} />
            <span className={`badge ${getVerificationBadgeClass()}`} data-testid="header-verification-status">
              {verificationStatus}
            </span>
          </div>

          <div className="health-pill" title="Ethereum EVM Provenance Node Status">
            <span className={`dot ${isBlockchainConnected ? 'online' : 'offline'}`} />
            <span>Blockchain: <strong>{isBlockchainConnected ? 'CONNECTED' : 'DISCONNECTED'}</strong></span>
          </div>

          <div className="health-pill" title={`Detection Engine Posture: ${readiness.label}`}>
            <span className={`dot ${readiness.tone === 'success' ? 'online' : readiness.tone === 'danger' ? 'offline' : 'warning'}`} />
            <span>Model: <strong>{isModelLoaded ? 'LOADED' : 'UNLOADED'}</strong></span>
            <span className="font-xs text-muted" data-testid="header-readiness-posture">
              ({readiness.shortLabel})
            </span>
          </div>

          <button
            className="btn btn-secondary btn-sm"
            onClick={onRefresh}
            disabled={isRefreshing}
            title="Refresh system status"
            aria-label="Refresh status"
            data-testid="header-refresh-btn"
          >
            {isRefreshing ? (
              <span className="spinner" />
            ) : (
              <>
                <Icon name="refresh" size={14} />
                <span>Refresh</span>
              </>
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
