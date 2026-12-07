"""Model lifecycle and fail-closed verification gatekeeper service.

CRITICAL SECURITY REQUIREMENT:
The system must NOT load the serialized model artifact before its cryptographic
integrity and blockchain provenance verification succeeds.
If verification fails (HASH_MISMATCH, NOT_REGISTERED, BLOCKCHAIN_UNAVAILABLE,
or FILE_NOT_FOUND), the model remains UNLOADED and inference remains BLOCKED.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import io
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple, Union

import joblib

from core.hashing import calculate_sha256
from backend.services.audit_service import AuditService
from backend.services.verification_service import VerificationService

# Upper bound for in-memory snapshot verification (256 MiB; canonical models are ~6 MB and ~19 MB)
MAX_ARTIFACT_SIZE_BYTES = 256 * 1024 * 1024


class ModelLoadError(RuntimeError):
    """Raised when secure model loading fails closed."""

    def __init__(
        self,
        message: str,
        status: str = "SYSTEM_ERROR",
        error_code: str = "LOAD_FAILED",
    ) -> None:
        super().__init__(message)
        self.status = status
        self.error_code = error_code


@dataclass(frozen=True)
class AuthorizationEvidence:
    """Immutable authorization evidence bound to a specific verified artifact and lifecycle epoch."""

    model_id: str
    model_version: str
    model_path: str
    trusted_hash: str
    verified_at: str
    contract_address: Optional[str]
    epoch: int

    def matches(
        self,
        model_id: str,
        model_version: str,
        model_path: Path,
        epoch: int,
        expected_contract_address: Optional[str] = None,
    ) -> bool:
        """Verify that evidence strictly matches the current model identity, path, epoch, and contract context."""
        contract_ok = (
            expected_contract_address is None
            or (
                self.contract_address is not None
                and self.contract_address.lower() == expected_contract_address.lower()
            )
        )
        return (
            self.model_id == model_id
            and self.model_version == model_version
            and self.model_path == str(model_path.resolve())
            and self.epoch == epoch
            and contract_ok
        )


class ModelService:
    """Manages model artifact lifecycle protected by a strict pre-load verification gate."""

    def __init__(
        self,
        model_path: Union[str, Path],
        model_id: str = "iot-ids-rf",
        model_version: str = "v1.0.0",
        algorithm: str = "RandomForestClassifier",
        audit_service: Optional[AuditService] = None,
        lifecycle_lock: Optional[threading.RLock] = None,
        registry_context_provider: Optional[Callable[[], Optional[str]]] = None,
    ) -> None:
        self.model_path = Path(model_path)
        self.model_id = model_id
        self.model_version = model_version
        self.algorithm = algorithm
        self.audit_service = audit_service
        self._lock: threading.RLock = lifecycle_lock if lifecycle_lock is not None else threading.RLock()
        self._registry_context_provider = registry_context_provider

        # Lifecycle gate state
        self._lifecycle_epoch: int = 0
        self._authorized_evidence: Optional[AuthorizationEvidence] = None
        self.is_loaded: bool = False
        self.model_pipeline: Any = None
        self.verification_status: str = "UNVERIFIED"
        self.last_verification_result: Optional[Dict[str, Any]] = None
        self.last_verified_at: Optional[str] = None

    def _invalidate_locked(self, new_status: str = "UNVERIFIED", clear_result: bool = True) -> None:
        """Invalidate authorization and purge loaded pipeline (caller must hold self._lock)."""
        self._lifecycle_epoch += 1
        self._authorized_evidence = None
        self.model_pipeline = None
        self.is_loaded = False
        self.verification_status = new_status
        if clear_result:
            self.last_verification_result = None
            self.last_verified_at = None

    def verify(self, verification_service: VerificationService) -> Dict[str, Any]:
        """Execute cryptographic integrity verification against the blockchain registry.

        CRITICAL SECURITY INVARIANT:
        This operation verifies the artifact SHA-256 against ModelRegistry.sol, but
        DOES NOT load or deserialize the model into memory.
        If verification succeeds, immutable authorization evidence is bound to the
        verified identity, path, digest, and lifecycle epoch.
        If verification fails or a conflicting reset occurred, any previously loaded
        pipeline and authorization evidence are purged fail-closed.
        """
        with self._lock:
            start_epoch = self._lifecycle_epoch
            target_path = Path(self.model_path)
            target_id = self.model_id
            target_version = self.model_version

        try:
            v_res = verification_service.verify(
                model_path=target_path,
                model_id=target_id,
                version=target_version,
            )
        except Exception:
            with self._lock:
                context_changed = (
                    self._lifecycle_epoch != start_epoch
                    or Path(self.model_path) != target_path
                    or self.model_id != target_id
                    or self.model_version != target_version
                )
                if not context_changed:
                    self._invalidate_locked(new_status="UNVERIFIED", clear_result=False)
            raise

        with self._lock:
            context_changed = (
                self._lifecycle_epoch != start_epoch
                or Path(self.model_path) != target_path
                or self.model_id != target_id
                or self.model_version != target_version
            )
            if context_changed:
                return {
                    **v_res,
                    "verified": False,
                    "status": self.verification_status,
                    "is_loaded": self.is_loaded,
                    "message": "Verification result discarded due to concurrent lifecycle state change.",
                }

            self.last_verification_result = v_res
            self.last_verified_at = v_res.get("timestamp")

            registered_hash = v_res.get("registered_hash")
            local_hash = v_res.get("local_hash")
            is_valid_verified = (
                v_res.get("verified") is True
                and v_res.get("status") == "VERIFIED"
                and isinstance(registered_hash, str)
                and len(registered_hash) == 64
                and isinstance(local_hash, str)
                and hmac.compare_digest(local_hash.lower(), registered_hash.lower())
            )

            if is_valid_verified:
                self.verification_status = "VERIFIED"
                self._authorized_evidence = AuthorizationEvidence(
                    model_id=target_id,
                    model_version=target_version,
                    model_path=str(target_path.resolve()),
                    trusted_hash=registered_hash.lower(),
                    verified_at=str(v_res.get("timestamp") or ""),
                    contract_address=v_res.get("contract_address"),
                    epoch=self._lifecycle_epoch,
                )
            else:
                # FAIL-CLOSED: strictly prohibit loading and purge memory/evidence
                failure_status = v_res.get("status", "UNVERIFIED")
                self._invalidate_locked(new_status=failure_status, clear_result=False)

                if self.audit_service:
                    self.audit_service.log_event(
                        event_type="MODEL_LOAD_BLOCKED",
                        status="WARNING" if failure_status != "BLOCKCHAIN_UNAVAILABLE" else "ERROR",
                        model_id=self.model_id,
                        model_version=self.model_version,
                        verification_status=failure_status,
                        details={
                            "reason": v_res.get("message"),
                            "status": failure_status,
                            "local_hash": local_hash,
                            "registered_hash": registered_hash,
                        },
                    )

            v_res["is_loaded"] = self.is_loaded
            return v_res

    def load_model(self) -> Dict[str, Any]:
        """Explicitly load a verified model artifact via exact-byte snapshot validation.

        Enforces TOCTOU-resistant exact-byte verification:
        1. Require VERIFIED status and bound AuthorizationEvidence.
        2. Read current artifact into an immutable in-memory bytes snapshot.
        3. Recompute SHA-256 over the exact snapshot bytes and compare to trusted_hash.
        4. Deserialize ONLY from the validated in-memory byte stream (io.BytesIO).
        5. Publish model_pipeline and is_loaded=True only after deserialization succeeds.
        """
        with self._lock:
            if self.verification_status != "VERIFIED" or self._authorized_evidence is None:
                current_status = self.verification_status
                self._invalidate_locked(new_status=current_status, clear_result=False)
                msg = (
                    f"Cannot load unverified model (current status: '{current_status}'). "
                    "Run /model/verify first."
                )
                if self.audit_service:
                    self.audit_service.log_event(
                        event_type="MODEL_LOAD_BLOCKED",
                        status="WARNING",
                        model_id=self.model_id,
                        model_version=self.model_version,
                        verification_status=current_status,
                        details={
                            "error_code": "NOT_VERIFIED",
                            "message": msg,
                        },
                    )
                raise ModelLoadError(msg, status=current_status, error_code="NOT_VERIFIED")

            evidence = self._authorized_evidence
            current_path = Path(self.model_path)
            expected_contract = (
                self._registry_context_provider() if self._registry_context_provider is not None else None
            )
            if not evidence.matches(
                self.model_id,
                self.model_version,
                current_path,
                self._lifecycle_epoch,
                expected_contract_address=expected_contract,
            ):
                self._invalidate_locked(new_status="UNVERIFIED", clear_result=True)
                msg = (
                    "Authorization evidence does not match current model identity, version, "
                    "artifact path, registry context, or lifecycle epoch. Re-verification required."
                )
                if self.audit_service:
                    self.audit_service.log_event(
                        event_type="MODEL_LOAD_BLOCKED",
                        status="WARNING",
                        model_id=self.model_id,
                        model_version=self.model_version,
                        verification_status="UNVERIFIED",
                        details={
                            "error_code": "EVIDENCE_CONTEXT_MISMATCH",
                            "message": msg,
                        },
                    )
                raise ModelLoadError(msg, status="UNVERIFIED", error_code="EVIDENCE_CONTEXT_MISMATCH")

            if not current_path.exists() or not current_path.is_file():
                self._invalidate_locked(new_status="FILE_NOT_FOUND", clear_result=True)
                msg = f"Authorized model artifact not found at '{current_path}'."
                if self.audit_service:
                    self.audit_service.log_event(
                        event_type="MODEL_LOAD_BLOCKED",
                        status="WARNING",
                        model_id=self.model_id,
                        model_version=self.model_version,
                        verification_status="FILE_NOT_FOUND",
                        details={
                            "error_code": "FILE_NOT_FOUND",
                            "model_path": str(current_path),
                            "message": msg,
                        },
                    )
                raise ModelLoadError(msg, status="FILE_NOT_FOUND", error_code="FILE_NOT_FOUND")

            try:
                file_size = current_path.stat().st_size
                if file_size > MAX_ARTIFACT_SIZE_BYTES:
                    self._invalidate_locked(new_status="SYSTEM_ERROR", clear_result=True)
                    msg = f"Artifact size ({file_size} bytes) exceeds safe in-memory snapshot limit ({MAX_ARTIFACT_SIZE_BYTES} bytes)."
                    if self.audit_service:
                        self.audit_service.log_event(
                            event_type="SYSTEM_ERROR",
                            status="ERROR",
                            model_id=self.model_id,
                            model_version=self.model_version,
                            verification_status="SYSTEM_ERROR",
                            details={"error_code": "ARTIFACT_SIZE_EXCEEDED", "error": msg},
                        )
                    raise ModelLoadError(msg, status="SYSTEM_ERROR", error_code="ARTIFACT_SIZE_EXCEEDED")

                # Bounded read guarantees at most MAX_ARTIFACT_SIZE_BYTES + 1 bytes enter memory
                # even if the file grows on disk after stat().
                with current_path.open("rb") as f_artifact:
                    artifact_bytes: Optional[bytes] = f_artifact.read(MAX_ARTIFACT_SIZE_BYTES + 1)

                if len(artifact_bytes) > MAX_ARTIFACT_SIZE_BYTES:
                    artifact_bytes = None
                    self._invalidate_locked(new_status="SYSTEM_ERROR", clear_result=True)
                    msg = f"Artifact stream exceeded safe in-memory snapshot limit ({MAX_ARTIFACT_SIZE_BYTES} bytes) during bounded read."
                    if self.audit_service:
                        self.audit_service.log_event(
                            event_type="SYSTEM_ERROR",
                            status="ERROR",
                            model_id=self.model_id,
                            model_version=self.model_version,
                            verification_status="SYSTEM_ERROR",
                            details={"error_code": "ARTIFACT_SIZE_EXCEEDED", "error": msg},
                        )
                    raise ModelLoadError(msg, status="SYSTEM_ERROR", error_code="ARTIFACT_SIZE_EXCEEDED")
            except ModelLoadError:
                raise
            except Exception as e:
                self._invalidate_locked(new_status="SYSTEM_ERROR", clear_result=True)
                msg = f"Failed to read model artifact snapshot: {e}"
                if self.audit_service:
                    self.audit_service.log_event(
                        event_type="SYSTEM_ERROR",
                        status="ERROR",
                        model_id=self.model_id,
                        model_version=self.model_version,
                        verification_status="SYSTEM_ERROR",
                        details={"error_code": "SNAPSHOT_READ_FAILED", "error": str(e)},
                    )
                raise ModelLoadError(msg, status="SYSTEM_ERROR", error_code="SNAPSHOT_READ_FAILED")

            snapshot_sha256 = hashlib.sha256(artifact_bytes).hexdigest().lower()
            if not hmac.compare_digest(snapshot_sha256, evidence.trusted_hash):
                artifact_bytes = None
                self._invalidate_locked(new_status="HASH_MISMATCH", clear_result=True)
                msg = (
                    "Model artifact bytes changed after verification (HASH_MISMATCH). "
                    "Exact-byte loading aborted fail-closed."
                )
                if self.audit_service:
                    self.audit_service.log_event(
                        event_type="MODEL_LOAD_BLOCKED",
                        status="WARNING",
                        model_id=self.model_id,
                        model_version=self.model_version,
                        verification_status="HASH_MISMATCH",
                        details={
                            "error_code": "HASH_MISMATCH",
                            "observed_hash": snapshot_sha256,
                            "registered_hash": evidence.trusted_hash,
                            "reason": msg,
                        },
                    )
                raise ModelLoadError(msg, status="HASH_MISMATCH", error_code="HASH_MISMATCH")

            buffer: Optional[io.BytesIO] = None
            try:
                buffer = io.BytesIO(artifact_bytes)
                loaded_pipeline = joblib.load(buffer)
            except Exception as e:
                self._invalidate_locked(new_status="SYSTEM_ERROR", clear_result=True)
                msg = f"Failed to deserialize verified model snapshot: {e}"
                if self.audit_service:
                    self.audit_service.log_event(
                        event_type="SYSTEM_ERROR",
                        status="ERROR",
                        model_id=self.model_id,
                        model_version=self.model_version,
                        verification_status="SYSTEM_ERROR",
                        details={"error_code": "DESERIALIZATION_FAILED", "error": str(e)},
                    )
                raise ModelLoadError(msg, status="SYSTEM_ERROR", error_code="DESERIALIZATION_FAILED")
            finally:
                if buffer is not None:
                    buffer.close()
                artifact_bytes = None

            # Persist mandatory MODEL_LOAD audit event before publishing loaded pipeline
            if self.audit_service:
                self.audit_service.log_event(
                    event_type="MODEL_LOAD",
                    status="SUCCESS",
                    model_id=self.model_id,
                    model_version=self.model_version,
                    verification_status="VERIFIED",
                    details={
                        "model_path": str(current_path),
                        "local_hash": snapshot_sha256,
                        "registered_hash": evidence.trusted_hash,
                        "exact_byte_snapshot": True,
                        "message": "Model passed exact-byte verification gate and was securely loaded from memory snapshot.",
                    },
                )

            # Publish loaded pipeline only after exact-byte digest validation, deserialization & audit succeed
            self.model_pipeline = loaded_pipeline
            self.is_loaded = True
            return {
                "status": "LOADED",
                "verification_status": "VERIFIED",
                "is_loaded": True,
                "model_id": self.model_id,
                "model_version": self.model_version,
                "snapshot_sha256": snapshot_sha256,
            }

    def get_inference_snapshot(self) -> Optional[Tuple[Any, str, str, str]]:
        """Atomically capture an authorized loaded pipeline snapshot for off-chain inference."""
        with self._lock:
            if (
                not self.is_loaded
                or self.verification_status != "VERIFIED"
                or self.model_pipeline is None
                or self._authorized_evidence is None
            ):
                return None
            return (
                self.model_pipeline,
                self.model_id,
                self.model_version,
                self.verification_status,
            )

    def verify_and_load(self, verification_service: VerificationService) -> Dict[str, Any]:
        """Convenience method combining verify() and load_model() for automated testing."""
        v_res = self.verify(verification_service)
        if v_res.get("verified") is True and v_res.get("status") == "VERIFIED":
            try:
                self.load_model()
                v_res["is_loaded"] = True
            except Exception as e:
                v_res["verified"] = False
                v_res["status"] = "SYSTEM_ERROR"
                v_res["is_loaded"] = False
                v_res["message"] = str(e)
        else:
            v_res["is_loaded"] = False
        return v_res

    def unload_model(self) -> None:
        """Purge model pipeline from memory and reset gate state."""
        with self._lock:
            self._invalidate_locked(new_status="UNVERIFIED", clear_result=True)

    def apply_security_fault_state(self, status: str) -> None:
        """Unload model, invalidate authorization, and set explicit security fault status."""
        with self._lock:
            self._invalidate_locked(new_status=status, clear_result=True)

    def reset_session(self) -> Dict[str, Any]:
        """Reset model authorization state for a fresh application session."""
        with self._lock:
            self._invalidate_locked(new_status="UNVERIFIED", clear_result=True)
            return {
                "model_id": self.model_id,
                "version": self.model_version,
                "verification_status": "UNVERIFIED",
                "is_loaded": False,
            }

    def get_status(self) -> Dict[str, Any]:
        """Return the current model status and verification record."""
        with self._lock:
            model_path = Path(self.model_path)
            model_id = self.model_id
            model_version = self.model_version
            algorithm = self.algorithm
            v_status = self.verification_status
            loaded = self.is_loaded
            last_verified_at = self.last_verified_at
            last_result = dict(self.last_verification_result) if self.last_verification_result else None

        local_hash = None
        artifact_size = None
        if model_path.exists() and model_path.is_file():
            try:
                local_hash = calculate_sha256(model_path)
                artifact_size = model_path.stat().st_size
            except Exception:
                local_hash = None

        registered_hash = None
        read_latency_ms = None
        contract_addr = None
        registered_at = None
        registrant = None
        v_details = {}
        if last_result:
            registered_hash = last_result.get("registered_hash")
            read_latency_ms = last_result.get("read_latency_ms")
            contract_addr = last_result.get("contract_address")
            registered_at = last_result.get("registered_at")
            registrant = last_result.get("registrant")
            v_details = last_result.get("details", {})

        if not contract_addr:
            from backend.config import settings
            contract_addr = settings.CONTRACT_ADDRESS

        return {
            "model_id": model_id,
            "model_version": model_version,
            "algorithm": algorithm,
            "model_path": str(model_path),
            "artifact_size_bytes": artifact_size,
            "local_sha256": local_hash,
            "registered_sha256": registered_hash,
            "contract_address": contract_addr,
            "registered_at": registered_at,
            "registrant": registrant,
            "verification_status": v_status,
            "is_loaded": loaded,
            "last_verified_at": last_verified_at,
            "read_latency_ms": read_latency_ms,
            "details": v_details,
            "security_qualification": (
                "Cryptographic integrity verification establishes binary correspondence with "
                "the registered artifact on-chain; it does not establish model correctness, "
                "adversarial robustness, or training-data safety."
            ),
        }
