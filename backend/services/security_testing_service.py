"""Controlled Security Testing & Canonical Recovery Service (Phase 7D.17 — ORG-04).

Extracts security demonstration scenario orchestration and canonical model
restoration from `backend/main.py` while preserving:
- Shared `lifecycle_lock` synchronization (no second lock)
- Exact Phase 7D.13–7D.15 endpoint contracts and HTTP error semantics
- Independent Stage 1 authorization boundary during Stage 2 faults
- Zero mutations to canonical `.joblib` model artifacts
"""

from __future__ import annotations

import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import HTTPException, status

from backend.schemas import (
    ModelReplacementResetResponse,
    ModelReplacementSimulationResponse,
)
from backend.services.audit_service import AuditService
from backend.services.model_service import ModelService
from backend.services.verification_service import VerificationService
from core.hashing import calculate_sha256

CANONICAL_STAGE1_SHA256 = "dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5"
CANONICAL_STAGE2_SHA256 = "596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208"


class SecurityTestingService:
    """Orchestrates ephemeral tamper/fault simulations and canonical recovery."""

    def __init__(
        self,
        model_service: ModelService,
        stage2_model_service: ModelService,
        verification_service: VerificationService,
        audit_service: AuditService,
        lifecycle_lock: threading.RLock,
        settings_obj: Any,
    ) -> None:
        self.model_service = model_service
        self.stage2_model_service = stage2_model_service
        self.verification_service = verification_service
        self.audit_service = audit_service
        self._lock = lifecycle_lock
        self.settings = settings_obj

    def run_scenario(self, scenario: str) -> Dict[str, Any]:
        """Execute a controlled security scenario on ephemeral temporary state."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            temp_dir = Path(tmp_dir)
            if scenario == "tampered_stage1":
                temp_model = temp_dir / "tampered_ids_model.joblib"
                data = bytearray(self.settings.MODEL_PATH.read_bytes())
                data[100] = (data[100] + 1) % 256
                temp_model.write_bytes(data)

                v_res = self.verification_service.verify(
                    model_path=temp_model,
                    model_id=self.settings.MODEL_ID,
                    version=self.settings.MODEL_VERSION,
                )
                with self._lock:
                    self.model_service.apply_security_fault_state(v_res["status"])
                self.audit_service.log_event(
                    event_type="MODEL_REPLACEMENT_DETECTED",
                    status="WARNING",
                    model_id=self.settings.MODEL_ID,
                    model_version=self.settings.MODEL_VERSION,
                    verification_status=v_res["status"],
                    details={
                        "scenario": scenario,
                        "registered_hash": v_res.get("registered_hash"),
                        "observed_hash": v_res.get("local_hash"),
                        "action_taken": "MODEL_LOAD_BLOCKED",
                        "reason": "Controlled Stage 1 replacement detected HASH_MISMATCH.",
                    },
                )
                return {
                    "scenario": scenario,
                    "status": v_res["status"],
                    "verified": v_res["verified"],
                    "model_id": self.settings.MODEL_ID,
                    "version": self.settings.MODEL_VERSION,
                    "local_hash": v_res.get("local_hash"),
                    "observed_hash": v_res.get("local_hash"),
                    "registered_hash": v_res.get("registered_hash"),
                    "action_taken": "MODEL_LOAD_BLOCKED",
                    "downstream_state": "LOCKED",
                    "message": "Tampered Stage 1 model rejected (HASH_MISMATCH). Loading blocked fail-closed.",
                }

            if scenario == "tampered_stage2":
                temp_model = temp_dir / "tampered_attack_classifier.joblib"
                data = bytearray(self.settings.STAGE2_MODEL_PATH.read_bytes())
                data[100] = (data[100] + 1) % 256
                temp_model.write_bytes(data)

                v_res = self.verification_service.verify(
                    model_path=temp_model,
                    model_id=self.settings.STAGE2_MODEL_ID,
                    version=self.settings.STAGE2_MODEL_VERSION,
                )
                with self._lock:
                    self.stage2_model_service.apply_security_fault_state(v_res["status"])
                self.audit_service.log_event(
                    event_type="MODEL_REPLACEMENT_DETECTED",
                    status="WARNING",
                    model_id=self.settings.STAGE2_MODEL_ID,
                    model_version=self.settings.STAGE2_MODEL_VERSION,
                    verification_status=v_res["status"],
                    details={
                        "scenario": scenario,
                        "registered_hash": v_res.get("registered_hash"),
                        "observed_hash": v_res.get("local_hash"),
                        "action_taken": "STAGE2_LOAD_BLOCKED",
                        "reason": "Controlled Stage 2 replacement detected HASH_MISMATCH; hierarchical inference and automatic binary fallback blocked.",
                    },
                )
                return {
                    "scenario": scenario,
                    "status": v_res["status"],
                    "verified": v_res["verified"],
                    "model_id": self.settings.STAGE2_MODEL_ID,
                    "version": self.settings.STAGE2_MODEL_VERSION,
                    "local_hash": v_res.get("local_hash"),
                    "observed_hash": v_res.get("local_hash"),
                    "registered_hash": v_res.get("registered_hash"),
                    "action_taken": "STAGE2_LOAD_BLOCKED",
                    "downstream_state": "LOCKED",
                    "message": "Tampered Stage 2 model rejected (HASH_MISMATCH). Stage 2 loading and automatic binary fallback blocked fail-closed.",
                }

            if scenario == "unregistered_version":
                v_res = self.verification_service.verify(
                    model_path=self.settings.MODEL_PATH,
                    model_id=self.settings.MODEL_ID,
                    version="v9.9.9",
                )
                with self._lock:
                    self.model_service.apply_security_fault_state(v_res["status"])
                return {
                    "scenario": scenario,
                    "status": v_res["status"],
                    "verified": v_res["verified"],
                    "model_id": self.settings.MODEL_ID,
                    "version": "v9.9.9",
                    "local_hash": v_res.get("local_hash"),
                    "observed_hash": v_res.get("local_hash"),
                    "registered_hash": None,
                    "action_taken": "MODEL_LOAD_BLOCKED",
                    "downstream_state": "LOCKED",
                    "message": "Unregistered model version v9.9.9 rejected (NOT_REGISTERED). Loading blocked fail-closed.",
                }

            if scenario == "missing_artifact":
                missing_path = temp_dir / "nonexistent_model.joblib"
                v_res = self.verification_service.verify(
                    model_path=missing_path,
                    model_id=self.settings.MODEL_ID,
                    version=self.settings.MODEL_VERSION,
                )
                with self._lock:
                    self.model_service.apply_security_fault_state(v_res["status"])
                self.audit_service.log_event(
                    event_type="MODEL_LOAD_BLOCKED",
                    status="WARNING",
                    model_id=self.settings.MODEL_ID,
                    model_version=self.settings.MODEL_VERSION,
                    verification_status=v_res["status"],
                    details={
                        "scenario": scenario,
                        "target_path": str(missing_path.name),
                        "action_taken": "MODEL_LOAD_BLOCKED",
                        "reason": "Controlled missing artifact scenario returned FILE_NOT_FOUND.",
                    },
                )
                return {
                    "scenario": scenario,
                    "status": v_res["status"],
                    "verified": v_res["verified"],
                    "model_id": self.settings.MODEL_ID,
                    "version": self.settings.MODEL_VERSION,
                    "local_hash": None,
                    "registered_hash": None,
                    "action_taken": "MODEL_LOAD_BLOCKED",
                    "downstream_state": "LOCKED",
                    "message": "Missing model artifact rejected (FILE_NOT_FOUND). Loading blocked fail-closed.",
                }

            if scenario == "legitimate":
                with self._lock:
                    outcome1 = self.model_service.verify_and_load(self.verification_service)
                    s2_error: Optional[Dict[str, Any]] = None
                    try:
                        outcome2 = self.stage2_model_service.verify_and_load(self.verification_service)
                        if not outcome2.get("verified") or not outcome2.get("is_loaded"):
                            s2_error = {
                                "status": outcome2.get("status", "SYSTEM_ERROR"),
                                "error_code": outcome2.get("status", "STAGE2_LOAD_FAILED"),
                                "message": outcome2.get("message") or "Stage 2 verification/loading failed.",
                            }
                    except Exception as s2_exc:
                        self.stage2_model_service.apply_security_fault_state("SYSTEM_ERROR")
                        self.audit_service.log_event(
                            event_type="SYSTEM_ERROR",
                            status="ERROR",
                            model_id=self.stage2_model_service.model_id,
                            model_version=self.stage2_model_service.model_version,
                            verification_status="SYSTEM_ERROR",
                            details={"scenario": "legitimate", "error": str(s2_exc)},
                        )
                        s2_error = {
                            "status": "SYSTEM_ERROR",
                            "error_code": "STAGE2_UNEXPECTED_LOAD_FAILURE",
                            "message": "Unexpected Stage 2 loading failure during legitimate scenario.",
                        }

                s1_ready = bool(self.model_service.is_loaded)
                s2_ready = bool(self.stage2_model_service.is_loaded)
                partial_failure = s1_ready and (s2_error is not None or not s2_ready)
                return {
                    "scenario": scenario,
                    "status": outcome1["status"],
                    "verified": outcome1["verified"],
                    "model_id": self.settings.MODEL_ID,
                    "version": self.settings.MODEL_VERSION,
                    "local_hash": outcome1.get("local_hash"),
                    "registered_hash": outcome1.get("registered_hash"),
                    "stage1_ready": s1_ready,
                    "stage2_ready": s2_ready,
                    "hierarchical_ready": bool(s1_ready and s2_ready),
                    "partial_failure": partial_failure,
                    "stage2_error": s2_error,
                    "action_taken": "PARTIAL_AUTHORIZATION" if partial_failure else "AUTHORIZED_AND_LOADED",
                    "downstream_state": "PARTIAL" if partial_failure else "UNLOCKED",
                    "message": (
                        "Stage 1 canonical model verified and loaded, but Stage 2 failed to load."
                        if partial_failure
                        else "Canonical models verified and loaded. Inference authorized."
                    ),
                }

            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Unknown scenario '{scenario}'. Supported: "
                    "'tampered_stage1', 'tampered_stage2', 'unregistered_version', 'missing_artifact', 'legitimate'."
                ),
            )

    def simulate_model_replacement(self) -> ModelReplacementSimulationResponse:
        """Legacy-compatible Stage 1 replacement simulation endpoint handler."""
        canonical_path = self.settings.MODEL_PATH
        model_id = self.settings.MODEL_ID
        version = self.settings.MODEL_VERSION

        if not canonical_path.exists():
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Canonical model artifact missing at {canonical_path}",
            )

        with tempfile.TemporaryDirectory() as tmp_dir:
            temp_model_path = Path(tmp_dir) / "ephemeral_replacement_candidate.joblib"
            canonical_bytes = bytearray(canonical_path.read_bytes())
            canonical_bytes[500] = (canonical_bytes[500] + 1) % 256
            temp_model_path.write_bytes(canonical_bytes)

            observed_sha = calculate_sha256(temp_model_path)
            v_res = self.verification_service.verify(
                model_path=temp_model_path,
                model_id=model_id,
                version=version,
            )

            with self._lock:
                self.model_service.apply_security_fault_state(v_res["status"])

            self.audit_service.log_event(
                event_type="MODEL_REPLACEMENT_DETECTED",
                status="WARNING",
                model_id=model_id,
                model_version=version,
                verification_status=v_res["status"],
                details={
                    "registered_hash": v_res.get("registered_hash"),
                    "observed_hash": observed_sha,
                    "action_taken": "MODEL_LOAD_BLOCKED",
                    "reason": "Observed digest does not match on-chain reference.",
                },
            )

            timeline = [
                {"step": 1, "name": "Original model identified", "status": "COMPLETED", "detail": f"{model_id}:{version}"},
                {"step": 2, "name": "Temporary demonstration copy created", "status": "COMPLETED", "detail": "Segregated ephemeral temp buffer"},
                {"step": 3, "name": "Temporary artifact modified", "status": "COMPLETED", "detail": "Controlled byte perturbation applied at offset 500"},
                {"step": 4, "name": "SHA-256 recalculated", "status": "COMPLETED", "detail": f"Observed: {observed_sha[:16]}..."},
                {"step": 5, "name": "Compared with registered digest", "status": "COMPLETED", "detail": "Queried ModelRegistry.sol digest"},
                {"step": 6, "name": "Integrity check evaluated", "status": "HASH_MISMATCH", "detail": "Observed digest does not match on-chain digest"},
                {"step": 7, "name": "Model loading blocked", "status": "COMPLETED", "detail": "Memory deserialization aborted fail-closed"},
                {"step": 8, "name": "Downstream inference locked", "status": "COMPLETED", "detail": "Network flow analysis disabled"},
            ]

            return ModelReplacementSimulationResponse(
                scenario="model_replacement",
                status=v_res["status"],
                verified=v_res["verified"],
                model_id=model_id,
                version=version,
                registered_hash=v_res.get("registered_hash"),
                observed_hash=observed_sha,
                action_taken="MODEL_LOAD_BLOCKED",
                downstream_state="LOCKED",
                message="Model replacement detected. Observed SHA-256 does not match on-chain registered digest. Model loading blocked fail-closed.",
                timeline=timeline,
            )

    def reset_canonical_models(self, reload: bool = False) -> ModelReplacementResetResponse:
        """Restore canonical state and confirm both Stage 1 and Stage 2 disk integrity."""
        canonical_path = self.settings.MODEL_PATH
        model_id = self.settings.MODEL_ID
        version = self.settings.MODEL_VERSION

        if not canonical_path.exists():
            with self._lock:
                self.model_service.apply_security_fault_state("FILE_NOT_FOUND")
                self.stage2_model_service.unload_model()
            self.audit_service.log_event(
                event_type="MODEL_LOAD_BLOCKED",
                status="ERROR",
                model_id=model_id,
                model_version=version,
                verification_status="FILE_NOT_FOUND",
                details={"scenario": "model_replacement_reset", "reason": "Canonical Stage 1 artifact missing."},
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Canonical model artifact missing at {canonical_path}",
            )

        canonical_sha = calculate_sha256(canonical_path)
        expected_sha = CANONICAL_STAGE1_SHA256
        if canonical_sha != expected_sha:
            with self._lock:
                self.model_service.apply_security_fault_state("HASH_MISMATCH")
                self.stage2_model_service.unload_model()
            self.audit_service.log_event(
                event_type="MODEL_LOAD_BLOCKED",
                status="ERROR",
                model_id=model_id,
                model_version=version,
                verification_status="HASH_MISMATCH",
                details={
                    "scenario": "model_replacement_reset",
                    "observed_hash": canonical_sha,
                    "expected_hash": expected_sha,
                    "reason": "Canonical Stage 1 hash mismatch during restoration.",
                },
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"CRITICAL: Canonical Stage 1 model hash {canonical_sha} does not match expected {expected_sha}",
            )

        stage2_path = self.settings.STAGE2_MODEL_PATH
        expected_s2_sha = CANONICAL_STAGE2_SHA256
        if not stage2_path.exists():
            with self._lock:
                self.model_service.unload_model()
                self.stage2_model_service.apply_security_fault_state("FILE_NOT_FOUND")
            self.audit_service.log_event(
                event_type="MODEL_LOAD_BLOCKED",
                status="ERROR",
                model_id=self.settings.STAGE2_MODEL_ID,
                model_version=self.settings.STAGE2_MODEL_VERSION,
                verification_status="FILE_NOT_FOUND",
                details={"scenario": "model_replacement_reset", "reason": "Canonical Stage 2 artifact missing."},
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Canonical Stage 2 model artifact missing at {stage2_path}",
            )

        stage2_sha = calculate_sha256(stage2_path)
        if stage2_sha != expected_s2_sha:
            with self._lock:
                self.model_service.unload_model()
                self.stage2_model_service.apply_security_fault_state("HASH_MISMATCH")
            self.audit_service.log_event(
                event_type="MODEL_LOAD_BLOCKED",
                status="ERROR",
                model_id=self.settings.STAGE2_MODEL_ID,
                model_version=self.settings.STAGE2_MODEL_VERSION,
                verification_status="HASH_MISMATCH",
                details={
                    "scenario": "model_replacement_reset",
                    "observed_hash": stage2_sha,
                    "expected_hash": expected_s2_sha,
                    "reason": "Canonical Stage 2 hash mismatch during restoration.",
                },
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"CRITICAL: Canonical Stage 2 model hash {stage2_sha} does not match expected {expected_s2_sha}",
            )

        if reload:
            with self._lock:
                outcome = self.model_service.verify_and_load(self.verification_service)
                s2_partial = False
                try:
                    outcome2 = self.stage2_model_service.verify_and_load(self.verification_service)
                    if not outcome2.get("verified") or not outcome2.get("is_loaded"):
                        s2_partial = True
                except Exception as s2_exc:
                    s2_partial = True
                    self.stage2_model_service.apply_security_fault_state("SYSTEM_ERROR")
                    self.audit_service.log_event(
                        event_type="SYSTEM_ERROR",
                        status="ERROR",
                        model_id=self.stage2_model_service.model_id,
                        model_version=self.stage2_model_service.model_version,
                        verification_status="SYSTEM_ERROR",
                        details={"scenario": "model_replacement_reset", "error": str(s2_exc)},
                    )
            action_taken = "PARTIAL_AUTHORIZATION" if s2_partial else "AUTHORIZED_AND_LOADED"
            downstream_state = "PARTIAL" if s2_partial else "UNLOCKED"
            v_status = outcome["status"]
            verified = outcome["verified"]
            msg = (
                "Stage 1 canonical model verified and restored, but Stage 2 failed to load."
                if s2_partial
                else "Canonical model verified against on-chain registry and restored to memory. Inference authorized."
            )
        else:
            with self._lock:
                self.model_service.unload_model()
                self.stage2_model_service.unload_model()
            action_taken = "CANONICAL_RESTORED"
            downstream_state = "LOCKED"
            v_status = "UNVERIFIED"
            verified = False
            msg = "Canonical model restored on disk. Model is UNVERIFIED and UNLOADED. Explicit verification and load required."

        self.audit_service.log_event(
            event_type="MODEL_RESTORED",
            status="SUCCESS",
            model_id=model_id,
            model_version=version,
            verification_status=v_status,
            details={
                "canonical_hash": canonical_sha,
                "registered_hash": expected_sha,
                "action_taken": action_taken,
            },
        )

        return ModelReplacementResetResponse(
            scenario="model_replacement_reset",
            status=v_status,
            verified=verified,
            model_id=model_id,
            version=version,
            canonical_hash=canonical_sha,
            registered_hash=expected_sha,
            action_taken=action_taken,
            downstream_state=downstream_state,
            message=msg,
        )

    def simulate_unregistered_version(self) -> Dict[str, Any]:
        """Demonstrate rejection of an unregistered model version candidate."""
        model_id = self.settings.MODEL_ID
        version = "v9.9.9"
        v_res = self.verification_service.verify(
            model_path=self.settings.MODEL_PATH,
            model_id=model_id,
            version=version,
        )
        with self._lock:
            self.model_service.apply_security_fault_state(v_res["status"])
        return {
            "scenario": "unregistered_version",
            "status": v_res["status"],
            "verified": v_res["verified"],
            "model_id": model_id,
            "version": version,
            "local_hash": v_res.get("local_hash"),
            "registered_hash": None,
            "action_taken": "MODEL_LOAD_BLOCKED",
            "downstream_state": "LOCKED",
            "message": "Unregistered model version v9.9.9 rejected (NOT_REGISTERED). Loading blocked fail-closed.",
        }
