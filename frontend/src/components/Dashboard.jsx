import React from 'react';
import { aggregatePredictions, aggregateVerifications } from '../utils/analytics';
import { deriveEngineReadiness } from '../utils/engineReadiness';
import { AnalyticsSection } from './AnalyticsSection';
import { Icon } from './Icon';

function formatEventDetails(evt) {
  if (evt.prediction) {
    const cat = evt.details?.final_category || evt.details?.stage2_prediction || evt.prediction;
    return cat !== evt.prediction ? `${evt.prediction} (${cat})` : evt.prediction;
  }
  if (evt.details?.action_taken) {
    return evt.details.action_taken;
  }
  if (evt.details?.cryptographic_integrity) {
    return `Integrity: ${evt.details.cryptographic_integrity}`;
  }
  if (evt.details?.message) {
    return evt.details.message;
  }
  return '—';
}

export function Dashboard({
  health,
  modelStatus,
  stage2Status,
  auditSummary,
  isLoadingSummary = false,
  summaryError = null,
  onRefreshSummary,
  auditEvents = [],
  auditTotal = 0,
  analyticsEvents = [],
  analyticsTotal = 0,
  analyticsTruncated = false,
  analyticsMaxEvents = 2000,
  isLoadingAnalytics = false,
  analyticsError = null,
  onRefreshAnalytics,
  onNavigate,
}) {
  const isAppRunning = health?.application_status === 'running';
  const isBlockchainConnected = health?.blockchain_status === 'connected';
  const isModelLoaded = Boolean(modelStatus?.is_loaded ?? (health?.model_status === 'loaded'));
  const verificationStatus = modelStatus?.verification_status || 'UNVERIFIED';
  const readiness = deriveEngineReadiness(health, modelStatus, stage2Status);

  // Use authoritative full-history backend summary when loaded; show '—' on error;
  // fall back to local helper only when summary endpoint is unmocked/absent in legacy unit tests.
  const hasLoadedSummary = auditSummary !== null && auditSummary !== undefined;
  const summaryUnavailable = !hasLoadedSummary && Boolean(summaryError);
  const fallbackPred = !hasLoadedSummary && !summaryUnavailable ? aggregatePredictions(auditEvents) : null;
  const fallbackVerif = !hasLoadedSummary && !summaryUnavailable ? aggregateVerifications(auditEvents) : null;

  const totalPredictions = summaryUnavailable
    ? '—'
    : (auditSummary?.total_predictions ?? fallbackPred?.total ?? 0);
  const benignCount = summaryUnavailable
    ? '—'
    : (auditSummary?.benign_predictions ?? fallbackPred?.benignCount ?? 0);
  const attackCount = summaryUnavailable
    ? '—'
    : (auditSummary?.attack_predictions ?? fallbackPred?.attackCount ?? 0);

  const totalVerifications = summaryUnavailable
    ? '—'
    : (auditSummary?.total_verifications ?? fallbackVerif?.total ?? 0);
  const verificationSuccessCount = summaryUnavailable
    ? '—'
    : (auditSummary?.successful_verifications ?? fallbackVerif?.successCount ?? 0);
  const verificationFailureCount = summaryUnavailable
    ? '—'
    : (auditSummary?.failed_verifications ?? fallbackVerif?.failureCount ?? 0);
  const totalStoredEvents = summaryUnavailable
    ? '—'
    : (auditSummary?.total_events ?? auditTotal ?? 0);

  const formatTime = (ts) => {
    if (!ts) return '—';
    try {
      const d = new Date(ts);
      return d.toISOString().replace('T', ' ').slice(11, 19) + ' UTC';
    } catch {
      return String(ts);
    }
  };

  return (
    <div className="dashboard-page" data-testid="dashboard-page">
      <div className="console-section-header">
        <div>
          <h2 className="console-title">Security Operations Dashboard</h2>
          <p className="console-subtitle">
            System readiness, model provenance gate, and dataset-derived session telemetry.
          </p>
        </div>
        <span className="badge badge-secondary">Off-Chain Inference</span>
      </div>

      {/* 1. System Status Grid */}
      <div className="system-status-grid" data-testid="system-status-grid">
        <div className="status-card" data-testid="status-card-app">
          <div className="card-header-sm">
            <span className="card-title-sm">Application Service</span>
            <span className={`status-dot ${isAppRunning ? 'online' : 'offline'}`} />
          </div>
          <div className="card-value-large font-mono">
            {health?.application_status?.toUpperCase() || 'OFFLINE'}
          </div>
          <div className="card-footer-meta">
            FastAPI: <code>127.0.0.1:8000</code>
          </div>
        </div>

        <div className="status-card" data-testid="status-card-blockchain">
          <div className="card-header-sm">
            <span className="card-title-sm">Blockchain Registry</span>
            <span className={`status-dot ${isBlockchainConnected ? 'online' : 'offline'}`} />
          </div>
          <div className="card-value-large font-mono">
            {isBlockchainConnected ? 'CONNECTED' : 'DISCONNECTED'}
          </div>
          <div className="card-footer-meta">
            Contract: <code>ModelRegistry.sol</code>
          </div>
        </div>

        <div className="status-card" data-testid="status-card-model">
          <div className="card-header-sm">
            <span className="card-title-sm">Model Provenance Gate</span>
            <span
              className={`status-dot ${
                verificationStatus === 'VERIFIED'
                  ? 'online'
                  : verificationStatus === 'HASH_MISMATCH'
                  ? 'offline'
                  : 'warning'
              }`}
            />
          </div>
          <div className="card-value-large font-mono" data-testid="dashboard-verification-status">
            {verificationStatus}
          </div>
          <div className="card-footer-meta">
            Posture: <strong>{readiness.label}</strong>
          </div>
        </div>

        <div className="status-card" data-testid="status-card-identity">
          <div className="card-header-sm">
            <span className="card-title-sm">Active Detector</span>
            <span className="badge badge-info">Stage 1</span>
          </div>
          <div className="card-value-medium font-mono" data-testid="dashboard-model-id">
            {modelStatus?.model_id || 'iot-ids-rf'}:{modelStatus?.model_version || 'v1.0.0'}
          </div>
          <div className="card-footer-meta">
            Algorithm: <code>{modelStatus?.algorithm || 'RandomForestClassifier'}</code>
          </div>
        </div>
      </div>

      {/* 2. Detection & Verification Summary */}
      <div className="console-panel" style={{ marginTop: '1.25rem' }} data-testid="detection-summary-panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Detection &amp; Verification Summary</h3>
            <p className="panel-subtitle">
              Complete SQLite operational audit history (UNSW-NB15 detector evaluations).
            </p>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <span
              className={`badge ${summaryError ? 'badge-warning' : 'badge-secondary'}`}
              data-testid="dashboard-summary-scope-badge"
            >
              {summaryError && auditSummary
                ? 'Cached History (Refresh Failed)'
                : summaryError
                ? 'Summary Unavailable'
                : 'Operational Audit History'}
            </span>
            {onRefreshSummary && (
              <button
                className="btn btn-secondary btn-sm"
                onClick={onRefreshSummary}
                disabled={isLoadingSummary}
                data-testid="summary-refresh-btn"
              >
                <Icon name="refresh" size={13} />
                <span>{isLoadingSummary ? 'Refreshing...' : 'Refresh Summary'}</span>
              </button>
            )}
          </div>
        </div>

        {summaryError && (
          <div className="alert alert-danger" data-testid="summary-error-alert" style={{ marginBottom: '1rem' }}>
            <strong>Summary Unavailable:</strong> {summaryError}
            {auditSummary ? ' Showing previously cached totals.' : ''}
          </div>
        )}

        <div className="summary-metrics-row">
          <div className="summary-metric-box">
            <span className="summary-label">Total Predictions</span>
            <span className="summary-number font-mono" data-testid="summary-total-predictions">{totalPredictions}</span>
            <span className="summary-subtext">Off-chain evaluations</span>
          </div>

          <div className="summary-metric-box">
            <span className="summary-label">Benign Flows</span>
            <span className="summary-number font-mono text-success" data-testid="summary-benign-count">{benignCount}</span>
            <span className="summary-subtext">Normal traffic</span>
          </div>

          <div className="summary-metric-box">
            <span className="summary-label">Attack Detections</span>
            <span className="summary-number font-mono text-danger" data-testid="summary-attack-count">{attackCount}</span>
            <span className="summary-subtext">Routed to Stage 2</span>
          </div>

          <div className="summary-metric-box">
            <span className="summary-label">Provenance Checks</span>
            <span className="summary-number font-mono" style={{ color: 'var(--accent-blue)' }}>{totalVerifications}</span>
            <span className="summary-subtext">{verificationSuccessCount} verified / {verificationFailureCount} failed</span>
          </div>

          <div className="summary-metric-box">
            <span className="summary-label">Total Audit Events</span>
            <span className="summary-number font-mono" data-testid="summary-total-events">{totalStoredEvents}</span>
            <span className="summary-subtext">Complete SQLite store</span>
          </div>
        </div>
      </div>

      {/* 3. Operational Analytics & Audit Visualization */}
      <div style={{ marginTop: '1.25rem' }}>
        <AnalyticsSection
          events={analyticsEvents.length > 0 ? analyticsEvents : auditEvents}
          totalEventsCount={analyticsTotal || auditTotal}
          isTruncated={analyticsTruncated}
          maxEvents={analyticsMaxEvents}
          isLoading={isLoadingAnalytics}
          error={analyticsError}
          onRefresh={onRefreshAnalytics}
        />
      </div>

      {/* 4. Recent Security Events Table */}
      <div className="console-panel" style={{ marginTop: '1.25rem' }} data-testid="recent-events-panel">
        <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <h3 className="panel-title">Recent Security Events</h3>
            <p className="panel-subtitle">Latest verification and classification records.</p>
          </div>
          {onNavigate && (
            <button
              className="btn btn-secondary btn-sm"
              onClick={() => onNavigate('audit')}
              data-testid="view-audit-link-btn"
            >
              <span>Full Audit Log</span>
              <Icon name="arrowRight" size={14} />
            </button>
          )}
        </div>

        {auditEvents.length === 0 ? (
          <div className="empty-state-box">
            No audit events recorded. Run model verification or flow inference to populate the log.
          </div>
        ) : (
          <div className="table-responsive">
            <table className="console-table" data-testid="recent-events-table">
              <thead>
                <tr>
                  <th style={{ width: '110px' }}>Time (UTC)</th>
                  <th style={{ width: '200px' }}>Event</th>
                  <th style={{ width: '130px' }}>Status</th>
                  <th style={{ width: '200px' }}>Target Model</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {auditEvents.slice(0, 6).map((evt) => (
                  <tr key={evt.event_id || evt.timestamp}>
                    <td className="font-mono font-xs text-muted">{formatTime(evt.timestamp)}</td>
                    <td>
                      <span className="event-type-badge font-mono">{evt.event_type}</span>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          evt.status === 'SUCCESS' || evt.verification_status === 'VERIFIED'
                            ? 'badge-success'
                            : evt.status === 'WARNING' || evt.verification_status === 'HASH_MISMATCH'
                            ? 'badge-danger'
                            : 'badge-secondary'
                        }`}
                      >
                        {evt.verification_status || evt.status || 'RECORDED'}
                      </span>
                    </td>
                    <td className="font-mono font-xs">
                      {evt.model_id ? `${evt.model_id}:${evt.model_version || 'v1.0.0'}` : 'iot-ids-rf:v1.0.0'}
                    </td>
                    <td className="font-xs text-secondary" style={{ maxWidth: '280px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {formatEventDetails(evt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 5. Operational Action Shortcuts */}
      {onNavigate && (
        <div className="shortcuts-row" style={{ marginTop: '1.25rem', display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
          <button
            className="btn btn-primary"
            onClick={() => onNavigate('detection')}
            data-testid="shortcut-detection-btn"
          >
            <Icon name="zap" size={15} />
            <span>Intrusion Detection</span>
          </button>
          <button
            className="btn btn-secondary"
            onClick={() => onNavigate('model-security')}
            data-testid="shortcut-model-security-btn"
          >
            <Icon name="shield" size={15} />
            <span>Model Security</span>
          </button>
          <button
            className="btn btn-secondary"
            onClick={() => onNavigate('security-testing')}
            data-testid="shortcut-security-testing-btn"
          >
            <Icon name="flask" size={15} />
            <span>Security Testing</span>
          </button>
        </div>
      )}
    </div>
  );
}
