import React, { useState, useEffect, useCallback, useRef } from 'react';
import { api, ApiError } from './api/client';
import { Header } from './components/Header';
import { Navigation } from './components/Navigation';
import { SecuritySolutionOverview } from './components/SecuritySolutionOverview';
import { Dashboard } from './components/Dashboard';
import { IntrusionDetection } from './components/IntrusionDetection';
import { ModelSecurity } from './components/ModelSecurity';
import { SecurityTesting } from './components/SecurityTesting';
import { AuditLog } from './components/AuditLog';
import { ResearchResults } from './components/ResearchResults';
import { AlertBanner } from './components/AlertBanner';

export function App() {
  // Navigation state (Default is Security Solution for coherent end-to-end demonstration)
  const [activeTab, setActiveTab] = useState('solution');
  const [modelSecurityStage, setModelSecurityStage] = useState('stage1');

  const handleNavigate = useCallback((tabId, stageTarget = null) => {
    if (stageTarget === 'stage1' || stageTarget === 'stage2') {
      setModelSecurityStage(stageTarget);
    }
    setActiveTab(tabId);
  }, []);

  // System states
  const [health, setHealth] = useState(null);
  const [modelStatus, setModelStatus] = useState(null);
  const [stage2Status, setStage2Status] = useState(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [generalError, setGeneralError] = useState(null);

  // Verification states
  const [isVerifying, setIsVerifying] = useState(false);
  const [verificationError, setVerificationError] = useState(null);
  const [lastVerifyResult, setLastVerifyResult] = useState(null);

  // Engine loading state
  const [isModelLoaded, setIsModelLoaded] = useState(false);

  // Prediction states
  const [isPredicting, setIsPredicting] = useState(false);
  const [predictionResult, setPredictionResult] = useState(null);
  const [predictionError, setPredictionError] = useState(null);

  // Audit states
  const [auditEvents, setAuditEvents] = useState([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditLimit] = useState(10);
  const [auditOffset, setAuditOffset] = useState(0);
  const [auditFilter, setAuditFilter] = useState('');
  const [isLoadingAudit, setIsLoadingAudit] = useState(false);
  const [auditError, setAuditError] = useState(null);

  // Analytics states
  const [analyticsEvents, setAnalyticsEvents] = useState([]);
  const [analyticsTotal, setAnalyticsTotal] = useState(0);
  const [analyticsTruncated, setAnalyticsTruncated] = useState(false);
  const [analyticsMaxEvents, setAnalyticsMaxEvents] = useState(2000);
  const [isLoadingAnalytics, setIsLoadingAnalytics] = useState(false);
  const [analyticsError, setAnalyticsError] = useState(null);

  // Full-history Dashboard summary state (Finding F)
  const [auditSummary, setAuditSummary] = useState(null);
  const [isLoadingSummary, setIsLoadingSummary] = useState(false);
  const [summaryError, setSummaryError] = useState(null);

  // Monotonic request & invalidation guards (Finding E)
  const authEpochRef = useRef(0);
  const inputRevisionRef = useRef(0);
  const predictRequestIdRef = useRef(0);
  const summaryRequestIdRef = useRef(0);
  const statusRequestIdRef = useRef(0);
  const modelStatusRef = useRef(null);
  const stage2StatusRef = useRef(null);
  const isModelLoadedRef = useRef(false);

  useEffect(() => {
    modelStatusRef.current = modelStatus;
  }, [modelStatus]);

  useEffect(() => {
    stage2StatusRef.current = stage2Status;
  }, [stage2Status]);

  useEffect(() => {
    isModelLoadedRef.current = isModelLoaded;
  }, [isModelLoaded]);

  // Fetch audit records for table & aggregates
  const loadAuditEvents = useCallback(async (limit = 10, offset = 0, filter = '') => {
    setIsLoadingAudit(true);
    setAuditError(null);
    try {
      const data = await api.getAuditEvents(limit, offset, filter || null);
      setAuditEvents(data?.events || []);
      setAuditTotal(data?.total || 0);
    } catch (err) {
      setAuditError(err.message || 'Failed to load audit records');
    } finally {
      setIsLoadingAudit(false);
    }
  }, []);

  // Fetch full-history audit summary for Dashboard cards
  const loadAuditSummary = useCallback(async () => {
    if (typeof api.getAuditSummary !== 'function') return;
    const reqId = ++summaryRequestIdRef.current;
    setIsLoadingSummary(true);
    setSummaryError(null);
    try {
      const data = await api.getAuditSummary();
      if (reqId !== summaryRequestIdRef.current) return;
      setAuditSummary(data);
    } catch (err) {
      if (reqId !== summaryRequestIdRef.current) return;
      setSummaryError(err.message || 'Failed to load operational audit summary');
    } finally {
      if (reqId === summaryRequestIdRef.current) {
        setIsLoadingSummary(false);
      }
    }
  }, []);

  // Fetch analytics records (bounded audit events for dashboard distribution charts)
  const loadAnalytics = useCallback(async () => {
    setIsLoadingAnalytics(true);
    setAnalyticsError(null);
    try {
      const data = typeof api.getAllAuditEvents === 'function'
        ? await api.getAllAuditEvents(500)
        : await api.getAuditEvents(100, 0, null);
      const loaded = data?.events || [];
      const total = data?.total || 0;
      const maxEv = data?.maxEvents || 2000;
      setAnalyticsEvents(loaded);
      setAnalyticsTotal(total);
      setAnalyticsMaxEvents(maxEv);
      setAnalyticsTruncated(Boolean(data?.truncated ?? (total > loaded.length)));
    } catch (err) {
      try {
        const fallbackData = await api.getAuditEvents(100, 0, null);
        const loaded = fallbackData?.events || [];
        const total = fallbackData?.total || 0;
        setAnalyticsEvents(loaded);
        setAnalyticsTotal(total);
        setAnalyticsMaxEvents(100);
        setAnalyticsTruncated(total > loaded.length);
      } catch (fallbackErr) {
        setAnalyticsError(err.message || fallbackErr.message || 'Failed to load analytics data');
      }
    } finally {
      setIsLoadingAnalytics(false);
    }
  }, []);

  // Fetch all system telemetry with monotonic status-request guard (prevents delayed status overwrite)
  const loadAll = useCallback(async () => {
    const statusReqId = ++statusRequestIdRef.current;
    setIsRefreshing(true);
    setGeneralError(null);
    try {
      const [healthData, statusData] = await Promise.all([
        api.getHealth(),
        api.getModelStatus('stage1'),
      ]);
      if (statusReqId !== statusRequestIdRef.current) return;

      setHealth(healthData);
      setModelStatus(statusData);
      const s1Loaded = Boolean(statusData?.is_loaded);
      setIsModelLoaded(s1Loaded);

      let s2Data = null;
      try {
        s2Data = await api.getModelStatus('stage2');
        if (statusReqId !== statusRequestIdRef.current) return;
        setStage2Status(s2Data);
      } catch {
        if (statusReqId !== statusRequestIdRef.current) return;
        setStage2Status(null);
      }

      const stage2FaultStatuses = new Set([
        'HASH_MISMATCH',
        'NOT_REGISTERED',
        'BLOCKCHAIN_UNAVAILABLE',
        'FILE_NOT_FOUND',
        'SYSTEM_ERROR',
      ]);
      const s2Fault = Boolean(s2Data && stage2FaultStatuses.has(s2Data.verification_status));

      // Invalidate active prediction if Stage 1 is unverified/unloaded OR Stage 2 entered a security/load fault.
      // Ordinary Stage 2 UNVERIFIED / VERIFIED-unloaded preserves valid Stage 1 binary-only predictions.
      if (!s1Loaded || statusData?.verification_status !== 'VERIFIED' || s2Fault) {
        authEpochRef.current += 1;
        setPredictionResult(null);
        setPredictionError(null);
        setIsPredicting(false);
        if (!s1Loaded || statusData?.verification_status !== 'VERIFIED') {
          setLastVerifyResult((prev) =>
            prev && (prev.model_id === 'iot-ids-rf' || prev.model_id === 'stage1') ? null : prev
          );
        }
      }
      if (s2Data && s2Data?.verification_status !== 'VERIFIED') {
        setLastVerifyResult((prev) =>
          prev && (prev.model_id === 'iot-ids-attack-classifier' || prev.model_id === 'stage2') ? null : prev
        );
      }

      await Promise.all([
        loadAuditSummary(),
        loadAnalytics(),
        loadAuditEvents(auditLimit, auditOffset, auditFilter),
      ]);
    } catch (err) {
      if (statusReqId !== statusRequestIdRef.current) return;
      setHealth(null);
      setGeneralError(
        `Backend Connection Alert: ${err.message}. Verify that the FastAPI backend server is running on http://127.0.0.1:8000.`
      );
    } finally {
      if (statusReqId === statusRequestIdRef.current) {
        setIsRefreshing(false);
      }
    }
  }, [loadAuditSummary, loadAnalytics, loadAuditEvents, auditLimit, auditOffset, auditFilter]);

  // Initial application mount: reset model authorization session and load system telemetry
  useEffect(() => {
    let isMounted = true;

    const initializeSession = async () => {
      setIsRefreshing(true);
      setGeneralError(null);
      authEpochRef.current += 1;
      setPredictionResult(null);
      setPredictionError(null);
      setLastVerifyResult(null);
      try {
        // Step 1: Explicitly reset backend model authorization state on fresh session/reload
        await api.resetModelSession();
      } catch (err) {
        if (!isMounted) return;
        setGeneralError(
          `Backend Connection Alert: ${err.message}. Verify that the FastAPI backend server is running on http://127.0.0.1:8000.`
        );
        setIsRefreshing(false);
        return;
      }

      if (!isMounted) return;
      // Step 2: Query system telemetry reflecting the unverified / unloaded session state
      await loadAll();
    };

    initializeSession();

    return () => {
      isMounted = false;
    };
  }, [loadAll]);

  // Handle explicit verification
  const handleVerify = async (target = 'stage1') => {
    setIsVerifying(true);
    setVerificationError(null);
    setLastVerifyResult(null);

    try {
      const result = await api.verifyModel(target);
      setLastVerifyResult(result);
      if (!result?.verified) {
        authEpochRef.current += 1;
        setPredictionResult(null);
        setPredictionError(null);
      }
      await loadAll();
      return result;
    } catch (err) {
      authEpochRef.current += 1;
      setPredictionResult(null);
      setPredictionError(null);
      setVerificationError(err.message || 'Verification request failed.');
      throw err;
    } finally {
      setIsVerifying(false);
    }
  };

  // Explicit invalidation hook when authorization resets, tampers, or restores begin
  const handleInvalidateAuthorization = useCallback(() => {
    authEpochRef.current += 1;
    predictRequestIdRef.current += 1;
    statusRequestIdRef.current += 1;
    setPredictionResult(null);
    setPredictionError(null);
    setIsPredicting(false);
    setLastVerifyResult(null);
  }, []);

  // Explicit invalidation hook when flow input changes or resets
  const handleInvalidatePredictionInput = useCallback(() => {
    inputRevisionRef.current += 1;
    predictRequestIdRef.current += 1;
    setPredictionResult(null);
    setPredictionError(null);
    setIsPredicting(false);
  }, []);

  // Handle explicit model load
  const handleLoadModel = async (target = null) => {
    try {
      const res = await api.loadModel(target);
      setIsModelLoaded(true);
      await loadAll();
      return res;
    } catch (err) {
      authEpochRef.current += 1;
      setPredictionResult(null);
      setPredictionError(null);
      setVerificationError(err.message || 'Model load blocked fail-closed.');
      throw err;
    }
  };

  // Handle flow prediction with monotonic request identity & stale-response protection (Finding E)
  const handlePredict = async (features, mode = 'hierarchical') => {
    const reqId = ++predictRequestIdRef.current;
    const startAuthEpoch = authEpochRef.current;
    const startInputRev = inputRevisionRef.current;

    const isObsolete = () =>
      reqId !== predictRequestIdRef.current ||
      startAuthEpoch !== authEpochRef.current ||
      startInputRev !== inputRevisionRef.current;

    setIsPredicting(true);
    setPredictionError(null);
    setPredictionResult(null);

    try {
      let result;
      if (mode === 'legacy') {
        const legacyRes = await api.predict(features);
        if (isObsolete()) return;
        result = { ...legacyRes, binary_only_mode: true };
      } else {
        try {
          result = await api.predictHierarchical(features);
          if (isObsolete()) return;
        } catch (hierErr) {
          if (isObsolete()) return;
          // Strict allowlist: binary-only fallback is permitted ONLY when:
          // 1. Request is still current (not obsolete)
          // 2. Stage 1 is verified and loaded
          // 3. Stage 2 is simply unverified/unloaded (no integrity or registry/RPC/file fault)
          // 4. The error is specifically HTTP 503 indicating Stage 2 / hierarchical model not loaded
          const curS1 = modelStatusRef.current;
          const curS2 = stage2StatusRef.current;
          const curLoaded = isModelLoadedRef.current;
          const stage1Ready = curS1?.verification_status === 'VERIFIED' && curLoaded;
          const s2Status = curS2?.verification_status || 'UNVERIFIED';
          const stage2OrdinaryUnloaded =
            !curS2?.is_loaded && (s2Status === 'UNVERIFIED' || s2Status === 'VERIFIED');
          const errMsg = hierErr?.message || '';
          const isExplicit503NotReady =
            hierErr instanceof ApiError &&
            hierErr.status === 503 &&
            !/HASH_MISMATCH|NOT_REGISTERED|BLOCKCHAIN_UNAVAILABLE|FILE_NOT_FOUND|tamper|mismatch/i.test(errMsg) &&
            /not loaded|not ready|unverified|unloaded|stage 2|hierarchical/i.test(errMsg);

          if (!(stage1Ready && stage2OrdinaryUnloaded && isExplicit503NotReady)) {
            throw hierErr;
          }

          const fallbackRes = await api.predict(features);
          if (isObsolete()) return;
          result = {
            ...fallbackRes,
            binary_only_mode: true,
            fallback_reason: errMsg,
          };
        }
      }
      if (isObsolete()) return;
      setPredictionResult(result);
      // Refresh audit logs and summary
      loadAuditSummary();
      loadAuditEvents(auditLimit, auditOffset, auditFilter);
      loadAnalytics();
    } catch (err) {
      if (isObsolete()) return;
      if (err instanceof ApiError && err.status === 503) {
        setPredictionError(
          `Inference Blocked (HTTP 503): Fail-closed verification gate active. Model is unverified or unloaded.`
        );
      } else {
        setPredictionError(err.message || 'Inference execution failed.');
      }
    } finally {
      if (reqId === predictRequestIdRef.current) {
        setIsPredicting(false);
      }
    }
  };

  return (
    <div className="app-shell">
      {/* Compact SOC Application Header */}
      <Header
        health={health}
        modelStatus={modelStatus}
        stage2Status={stage2Status}
        isRefreshing={isRefreshing}
        onRefresh={loadAll}
      />

      <main className="container">
        {generalError && (
          <AlertBanner
            type="danger"
            message={generalError}
            onDismiss={() => setGeneralError(null)}
          />
        )}

        {/* 7-Tab Operations Navigation */}
        <Navigation activeTab={activeTab} onSelectTab={setActiveTab} />

        {/* PAGE 0: SECURITY SOLUTION OVERVIEW (DEFAULT PRIMARY WORKFLOW) */}
        <div style={{ display: activeTab === 'solution' ? 'block' : 'none' }}>
          <SecuritySolutionOverview
            health={health}
            modelStatus={modelStatus}
            stage2Status={stage2Status}
            isModelLoaded={isModelLoaded}
            isVerifying={isVerifying}
            onVerify={handleVerify}
            verifyResult={lastVerifyResult}
            verificationError={verificationError}
            onLoadModel={handleLoadModel}
            predictionResult={predictionResult}
            predictionError={predictionError}
            auditEvents={auditEvents}
            onRefreshStatus={loadAll}
            onNavigate={handleNavigate}
          />
        </div>

        {/* PAGE 1: OPERATIONS DASHBOARD */}
        <div style={{ display: activeTab === 'dashboard' ? 'block' : 'none' }}>
          <Dashboard
            health={health}
            modelStatus={modelStatus}
            stage2Status={stage2Status}
            auditSummary={auditSummary}
            isLoadingSummary={isLoadingSummary}
            summaryError={summaryError}
            onRefreshSummary={loadAuditSummary}
            auditEvents={auditEvents}
            auditTotal={auditTotal}
            analyticsEvents={analyticsEvents}
            analyticsTotal={analyticsTotal}
            analyticsTruncated={analyticsTruncated}
            analyticsMaxEvents={analyticsMaxEvents}
            isLoadingAnalytics={isLoadingAnalytics}
            analyticsError={analyticsError}
            onRefreshAnalytics={loadAnalytics}
            onNavigate={setActiveTab}
          />
        </div>

        {/* PAGE 2: INTRUSION DETECTION (PRIMARY WORKBENCH) */}
        <div style={{ display: activeTab === 'detection' ? 'block' : 'none' }}>
          <IntrusionDetection
            health={health}
            isModelLoaded={isModelLoaded}
            isPredicting={isPredicting}
            onPredict={handlePredict}
            onInputInvalidate={handleInvalidatePredictionInput}
            predictionResult={predictionResult}
            predictionError={predictionError}
            modelStatus={modelStatus}
            stage2Status={stage2Status}
          />
        </div>

        {/* PAGE 3: MODEL SECURITY & PROVENANCE */}
        <div style={{ display: activeTab === 'model-security' ? 'block' : 'none' }}>
          <ModelSecurity
            health={health}
            modelStatus={modelStatus}
            stage2Status={stage2Status}
            isVerifying={isVerifying}
            onVerify={handleVerify}
            verifyResult={lastVerifyResult}
            onLoadModel={handleLoadModel}
            isModelLoaded={isModelLoaded}
            verificationError={verificationError}
            initialStage={modelSecurityStage}
          />
        </div>

        {/* PAGE 4: SECURITY TESTING FACILITY */}
        <div style={{ display: activeTab === 'security-testing' ? 'block' : 'none' }}>
          <SecurityTesting
            onModelStatusRefresh={loadAll}
            onAuthorizationInvalidate={handleInvalidateAuthorization}
            onNavigate={handleNavigate}
          />
        </div>

        {/* PAGE 5: LOCAL OPERATIONAL AUDIT LOG */}
        <div style={{ display: activeTab === 'audit' ? 'block' : 'none' }}>
          <AuditLog
            events={auditEvents}
            total={auditTotal}
            limit={auditLimit}
            offset={auditOffset}
            eventTypeFilter={auditFilter}
            onFilterChange={(newFilter) => {
              setAuditFilter(newFilter);
              setAuditOffset(0);
              loadAuditEvents(auditLimit, 0, newFilter);
            }}
            onPageChange={(newOffset) => {
              setAuditOffset(newOffset);
              loadAuditEvents(auditLimit, newOffset, auditFilter);
            }}
            onRefresh={() => loadAuditEvents(auditLimit, auditOffset, auditFilter)}
            isLoading={isLoadingAudit}
            error={auditError}
          />
        </div>

        {/* PAGE 6: EMPIRICAL RESEARCH RESULTS */}
        <div style={{ display: activeTab === 'research-results' ? 'block' : 'none' }}>
          <ResearchResults />
        </div>

        {/* Operational Console Footer Notice */}
        <footer className="console-footer">
          <div className="footer-content">
            <span className="footer-title">IoT Intrusion Detection Operations Console</span>
            <p className="footer-text font-xs text-muted">
              <strong>Research Prototype Disclosures:</strong> Blockchain-backed model provenance enforces pre-load verification against <code>ModelRegistry.sol</code>.
              Per-flow network intrusion classification is executed strictly off-chain with zero per-flow blockchain lookups.
              Response recommendations are advisory only; human operator approval is required for all mitigation workflows.
            </p>
          </div>
        </footer>
      </main>
    </div>
  );
}

export default App;
