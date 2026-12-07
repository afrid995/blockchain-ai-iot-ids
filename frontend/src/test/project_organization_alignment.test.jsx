import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { Navigation, CONSOLE_TABS } from '../components/Navigation';
import { Header } from '../components/Header';
import { Dashboard } from '../components/Dashboard';
import { SecurityTesting } from '../components/SecurityTesting';
import { ResearchResults } from '../components/ResearchResults';
import { SecuritySolutionOverview } from '../components/SecuritySolutionOverview';
import { ModelSecurity } from '../components/ModelSecurity';
import { api } from '../api/client';

describe('Phase 7D.17 — Project Organization & Workflow Alignment', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('O01/O02/O03: enforces the approved 7-tab navigation order with Security Solution first', () => {
    const labels = CONSOLE_TABS.map((t) => t.label);
    expect(labels).toEqual([
      'Security Solution',
      'Model Security',
      'Intrusion Detection',
      'Dashboard',
      'Security Testing',
      'Audit Log',
      'Research Results',
    ]);

    const onSelectTab = vi.fn();
    render(<Navigation activeTab="solution" onSelectTab={onSelectTab} />);
    const tabs = screen.getAllByRole('tab');
    expect(tabs).toHaveLength(7);
    expect(tabs[0]).toHaveTextContent('Security Solution');
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
  });

  it('O06: Header accurately distinguishes Stage 1-only vs full hierarchical Stage 1 + Stage 2 readiness', () => {
    const baseHealth = { application_status: 'running', blockchain_status: 'connected', model_status: 'loaded' };
    const s1Loaded = { model_id: 'iot-ids-rf', model_version: 'v1.0.0', verification_status: 'VERIFIED', is_loaded: true };
    const s2Unverified = { model_id: 'iot-ids-attack-classifier', model_version: 'v1.0.0', verification_status: 'UNVERIFIED', is_loaded: false };

    const { rerender } = render(
      <Header health={baseHealth} modelStatus={s1Loaded} stage2Status={s2Unverified} isRefreshing={false} onRefresh={() => {}} />
    );
    expect(screen.getByTestId('header-active-models')).toHaveTextContent('Stage 1: iot-ids-rf:v1.0.0');
    expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('BINARY READY (S1)');

    const s2Loaded = { ...s2Unverified, verification_status: 'VERIFIED', is_loaded: true };
    rerender(
      <Header health={baseHealth} modelStatus={s1Loaded} stage2Status={s2Loaded} isRefreshing={false} onRefresh={() => {}} />
    );
    expect(screen.getByTestId('header-active-models')).toHaveTextContent('Stage 1 (iot-ids-rf:v1.0.0) + Stage 2 (iot-ids-attack-classifier:v1.0.0)');
    expect(screen.getByTestId('header-readiness-posture')).toHaveTextContent('HIERARCHICAL READY');
  });

  it('O07/O08: Security Solution retains Verify/Load and links to Model Security with full 64-hex inspection', () => {
    const onNavigate = vi.fn();
    render(
      <SecuritySolutionOverview
        health={{ application_status: 'running', blockchain_status: 'connected' }}
        modelStatus={{ verification_status: 'UNVERIFIED', is_loaded: false }}
        stage2Status={{ verification_status: 'UNVERIFIED', is_loaded: false }}
        isModelLoaded={false}
        isVerifying={false}
        onNavigate={onNavigate}
      />
    );
    expect(screen.getByTestId('solution-verify-btn')).toBeInTheDocument();
    expect(screen.getByTestId('solution-load-btn')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('target-stage2-btn'));
    fireEvent.click(screen.getByTestId('solution-inspect-model-security-btn'));
    expect(onNavigate).toHaveBeenCalledWith('model-security', 'stage2');

    render(
      <ModelSecurity
        modelStatus={{ verification_status: 'VERIFIED', local_sha256: 'a'.repeat(64), registered_sha256: 'a'.repeat(64), is_loaded: true }}
        stage2Status={{ verification_status: 'UNVERIFIED', is_loaded: false }}
        isVerifying={false}
        isModelLoaded={true}
        initialStage="stage1"
      />
    );
    expect(screen.getByTestId('toggle-hash-format-btn')).toBeInTheDocument();
    expect(screen.getByTestId('registration-status')).toBeInTheDocument();
  });

  it('O09/O10/O11: Dashboard preserves full-history summary, removes duplicate bounded count cards, and retains charts/latency', () => {
    render(
      <Dashboard
        health={{ application_status: 'running', blockchain_status: 'connected', model_status: 'loaded' }}
        modelStatus={{ verification_status: 'VERIFIED', is_loaded: true, model_id: 'iot-ids-rf', model_version: 'v1.0.0' }}
        stage2Status={{ verification_status: 'VERIFIED', is_loaded: true }}
        auditSummary={{
          total_events: 150,
          total_predictions: 42,
          benign_predictions: 20,
          attack_predictions: 22,
          other_predictions: 0,
          total_verifications: 10,
          successful_verifications: 8,
          failed_verifications: 2,
        }}
        analyticsEvents={[
          { event_id: '1', event_type: 'PREDICTION', prediction: 'Normal', inference_latency_ms: 12.5, status: 'SUCCESS', timestamp: '2026-12-07T00:00:00Z' },
        ]}
        analyticsTotal={150}
        analyticsTruncated={false}
        analyticsMaxEvents={2000}
      />
    );
    expect(screen.getByTestId('summary-total-predictions')).toHaveTextContent('42');
    expect(screen.getByTestId('summary-total-events')).toHaveTextContent('150');
    expect(screen.queryByTestId('metric-predictions')).not.toBeInTheDocument();
    expect(screen.queryByTestId('metric-attacks')).not.toBeInTheDocument();
    expect(screen.getByTestId('metric-latency')).toBeInTheDocument();
    expect(screen.getByTestId('metric-analytics-scope')).toBeInTheDocument();
    expect(screen.getByTestId('prediction-chart')).toBeInTheDocument();
    expect(screen.getByTestId('latency-chart')).toBeInTheDocument();
  });

  it('O12/O13: Security Testing separates 4 negative scenarios from Canonical Recovery and keeps recovery accessible', async () => {
    const onNavigate = vi.fn();
    vi.spyOn(api, 'resetModelReplacement').mockResolvedValue({
      scenario: 'model_replacement_reset',
      status: 'UNVERIFIED',
      verified: false,
      action_taken: 'CANONICAL_RESTORED',
      canonical_hash: 'dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5',
    });

    render(<SecurityTesting onNavigate={onNavigate} />);
    expect(screen.getByTestId('negative-scenarios-section')).toBeInTheDocument();
    expect(screen.getByTestId('canonical-recovery-section')).toBeInTheDocument();
    expect(screen.getByTestId('restore-model-btn')).toBeEnabled();
    fireEvent.click(screen.getByTestId('recovery-return-solution-btn'));
    expect(onNavigate).toHaveBeenCalledWith('solution');
  });

  it('O14/O15: Research Results presents all 8 scientific sections and Phase 7D.16 overlap sensitivity', () => {
    render(<ResearchResults />);
    expect(screen.getByTestId('research-section-dataset')).toHaveTextContent('82,332');
    expect(screen.getByTestId('research-section-stage1')).toHaveTextContent('90.30%');
    expect(screen.getByTestId('research-section-stage2')).toHaveTextContent('119,341');
    expect(screen.getByTestId('research-section-stage2')).toHaveTextContent('103,611');
    expect(screen.getByTestId('research-section-hierarchical')).toHaveTextContent('75.05%');
    expect(screen.getByTestId('research-section-limitations')).toHaveTextContent('14.83%');
    expect(screen.getByTestId('research-section-overlap')).toHaveTextContent('1,302');
    expect(screen.getByTestId('research-section-overlap')).toHaveTextContent('90.06%');
    expect(screen.getByTestId('research-section-security')).toBeInTheDocument();
    expect(screen.getByTestId('research-section-overhead')).toHaveTextContent('32.06 ms');
  });
});
