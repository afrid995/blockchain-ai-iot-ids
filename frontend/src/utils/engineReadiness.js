/**
 * Authoritative engine readiness derivation from backend health and Stage 1 / Stage 2 model status.
 *
 * Strictly distinguishes:
 * - Backend Unavailable
 * - Stage 2 Security or Loading Failure (does not fall back to ordinary binary readiness)
 * - Engine Locked (unverified or Stage 1 unloaded/faulted)
 * - Verified but Unloaded
 * - Ordinary Stage 1-Only Binary Readiness
 * - Full Hierarchical Readiness (Stage 1 + Stage 2 verified & loaded)
 */

const STAGE2_FAULT_STATUSES = new Set([
  'HASH_MISMATCH',
  'NOT_REGISTERED',
  'BLOCKCHAIN_UNAVAILABLE',
  'FILE_NOT_FOUND',
  'SYSTEM_ERROR',
]);

export function deriveEngineReadiness(health, modelStatus, stage2Status) {
  if (!health || (health.application_status && health.application_status !== 'running')) {
    return {
      code: 'BACKEND_UNAVAILABLE',
      label: 'Backend Unavailable',
      shortLabel: 'OFFLINE',
      tone: 'danger',
      hierarchicalReady: false,
      binaryReady: false,
    };
  }

  const s1Status = modelStatus?.verification_status || 'UNVERIFIED';
  const s1Loaded = Boolean(modelStatus?.is_loaded);
  const s2Status = stage2Status?.verification_status || 'UNVERIFIED';
  const s2Loaded = Boolean(stage2Status?.is_loaded);

  if (STAGE2_FAULT_STATUSES.has(s2Status)) {
    return {
      code: 'STAGE2_FAULT',
      label: `Stage 2 Fault (${s2Status})`,
      shortLabel: 'STAGE 2 FAULT',
      tone: 'danger',
      hierarchicalReady: false,
      binaryReady: false,
    };
  }

  if (s1Status !== 'VERIFIED') {
    return {
      code: 'ENGINE_LOCKED',
      label: `Engine Locked (${s1Status})`,
      shortLabel: 'ENGINE LOCKED',
      tone: 'danger',
      hierarchicalReady: false,
      binaryReady: false,
    };
  }

  if (!s1Loaded) {
    return {
      code: 'VERIFIED_UNLOADED',
      label: 'Verified (Unloaded)',
      shortLabel: 'VERIFIED / UNLOADED',
      tone: 'warning',
      hierarchicalReady: false,
      binaryReady: false,
    };
  }

  if (s2Loaded && s2Status === 'VERIFIED') {
    return {
      code: 'HIERARCHICAL_READY',
      label: 'Hierarchical Ready (S1 + S2)',
      shortLabel: 'HIERARCHICAL READY',
      tone: 'success',
      hierarchicalReady: true,
      binaryReady: true,
    };
  }

  return {
    code: 'STAGE1_BINARY_READY',
    label: 'Stage 1 Ready (Binary Only)',
    shortLabel: 'BINARY READY (S1)',
    tone: 'warning',
    hierarchicalReady: false,
    binaryReady: true,
  };
}
