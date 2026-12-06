"""Phase 7D.13 Regression Tests: Findings A, B, and D.

Tests:
- Finding A (A01-A11): Exact-byte verification-to-deserialization & fail-closed gate.
- Finding B (B01-B08): Safe model lifecycle synchronization & consistent inference snapshots.
- Finding D (D01-D06): Explicit Stage 2 loading failure handling & strict binary fallback preservation.
"""

from __future__ import annotations

import hashlib
import io
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from backend.config import settings
from backend.main import create_app
from backend.services.audit_service import AuditService
from backend.services.hierarchical_service import HierarchicalService
from backend.services.model_service import ModelLoadError, ModelService
from backend.services.prediction_service import ModelNotReadyError, PredictionService
from backend.services.verification_service import VerificationService


class FakeRegistryClient:
    """In-memory mock BlockchainRegistryClient for isolated deterministic testing."""

    def __init__(self, registry_hashes: Dict[tuple[str, str], str]) -> None:
        self.registry_hashes = {k: v.lower() for k, v in registry_hashes.items()}
        self.contract_address = "0x1111111111111111111111111111111111111111"
        self.query_count = 0

    def is_connected(self) -> bool:
        return True

    def get_query_count(self) -> int:
        return self.query_count

    def verify_model_against_blockchain(
        self,
        model_path: Path,
        model_id: str,
        version: str,
    ) -> Dict[str, Any]:
        self.query_count += 1
        key = (model_id, version)
        if not model_path.exists() or not model_path.is_file():
            return {
                "verified": False,
                "status": "FILE_NOT_FOUND",
                "model_id": model_id,
                "version": version,
                "local_hash": None,
                "registered_hash": self.registry_hashes.get(key),
                "contract_address": self.contract_address,
                "message": "Artifact file missing.",
            }
        local_hash = hashlib.sha256(model_path.read_bytes()).hexdigest().lower()
        reg_hash = self.registry_hashes.get(key)
        if reg_hash is None:
            return {
                "verified": False,
                "status": "NOT_REGISTERED",
                "model_id": model_id,
                "version": version,
                "local_hash": local_hash,
                "registered_hash": None,
                "contract_address": self.contract_address,
                "message": "Model version not registered.",
            }
        if local_hash == reg_hash:
            return {
                "verified": True,
                "status": "VERIFIED",
                "model_id": model_id,
                "version": version,
                "local_hash": local_hash,
                "registered_hash": reg_hash,
                "contract_address": self.contract_address,
                "algorithm": "RandomForestClassifier",
                "registered_at": 1700000000,
                "registrant": "0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1",
                "artifact_size_bytes": model_path.stat().st_size,
                "read_latency_ms": 1.2,
                "message": "Verified against mock registry.",
            }
        return {
            "verified": False,
            "status": "HASH_MISMATCH",
            "model_id": model_id,
            "version": version,
            "local_hash": local_hash,
            "registered_hash": reg_hash,
            "contract_address": self.contract_address,
            "message": "Hash mismatch.",
        }


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def _make_dummy_joblib(path: Path, payload: Any) -> str:
    joblib.dump(payload, path)
    return _sha256_file(path)


# =============================================================================
# Finding A Tests (A01 - A11)
# =============================================================================


def test_a01_authorized_stage1_snapshot_loads_successfully(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    s1_hash = _sha256_file(settings.MODEL_PATH)
    client = FakeRegistryClient({(settings.MODEL_ID, settings.MODEL_VERSION): s1_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(settings.MODEL_PATH, settings.MODEL_ID, settings.MODEL_VERSION, audit_service=audit)

    v_res = svc.verify(verif)
    assert v_res["verified"] is True
    assert svc.is_loaded is False

    l_res = svc.load_model()
    assert l_res["status"] == "LOADED"
    assert l_res["is_loaded"] is True
    assert l_res["snapshot_sha256"] == s1_hash
    assert svc.is_loaded is True
    assert svc.model_pipeline is not None


def test_a02_authorized_stage2_snapshot_loads_successfully(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    s2_hash = _sha256_file(settings.STAGE2_MODEL_PATH)
    client = FakeRegistryClient({(settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION): s2_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(
        settings.STAGE2_MODEL_PATH,
        settings.STAGE2_MODEL_ID,
        settings.STAGE2_MODEL_VERSION,
        audit_service=audit,
    )

    assert svc.verify(verif)["verified"] is True
    l_res = svc.load_model()
    assert l_res["status"] == "LOADED"
    assert l_res["snapshot_sha256"] == s2_hash
    assert svc.is_loaded is True


def test_a03_artifact_modified_after_verification_is_rejected(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"version": "legit"})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    # Tamper after verify (TOCTOU)
    data = bytearray(artifact.read_bytes())
    data[-1] = (data[-1] + 1) % 256
    artifact.write_bytes(data)

    with pytest.raises(ModelLoadError) as exc:
        svc.load_model()
    assert exc.value.status == "HASH_MISMATCH"
    assert svc.is_loaded is False
    assert svc.verification_status == "HASH_MISMATCH"
    assert svc._authorized_evidence is None


def test_a04_artifact_replaced_after_verification_is_rejected(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"version": "legit"})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    # Replace with another valid joblib payload
    _make_dummy_joblib(artifact, {"version": "rogue"})

    with pytest.raises(ModelLoadError) as exc:
        svc.load_model()
    assert exc.value.status == "HASH_MISMATCH"
    assert svc.is_loaded is False
    assert svc.model_pipeline is None


def test_a05_artifact_deleted_after_verification_is_rejected(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"version": "legit"})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    artifact.unlink()

    with pytest.raises(ModelLoadError) as exc:
        svc.load_model()
    assert exc.value.status == "FILE_NOT_FOUND"
    assert svc.verification_status == "FILE_NOT_FOUND"
    assert svc._authorized_evidence is None
    assert svc.is_loaded is False


def test_a06_unauthorized_bytes_never_reach_joblib_load(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"version": "legit"})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    _make_dummy_joblib(artifact, {"version": "tampered"})

    with patch("backend.services.model_service.joblib.load") as mock_load:
        with pytest.raises(ModelLoadError):
            svc.load_model()
        mock_load.assert_not_called()


def test_a07_changing_original_path_after_snapshot_cannot_alter_deserialized_bytes(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"trusted": True})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True

    real_joblib_load = joblib.load
    observed_stream_types = []

    def inspecting_load(target, *args, **kwargs):
        observed_stream_types.append(type(target))
        # Mutate disk file right as deserialization begins; in-memory stream must remain untouched
        _make_dummy_joblib(artifact, {"trusted": False})
        return real_joblib_load(target, *args, **kwargs)

    with patch("backend.services.model_service.joblib.load", side_effect=inspecting_load):
        svc.load_model()

    assert observed_stream_types == [io.BytesIO]
    assert svc.model_pipeline == {"trusted": True}


def test_a12_bounded_read_enforces_max_artifact_size(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"ok": True})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True

    # Simulate limit smaller than artifact size; bounded read must reject without full load
    with patch("backend.services.model_service.MAX_ARTIFACT_SIZE_BYTES", 8):
        with pytest.raises(ModelLoadError) as exc:
            svc.load_model()
    assert exc.value.error_code == "ARTIFACT_SIZE_EXCEEDED"
    assert svc.is_loaded is False
    assert svc._authorized_evidence is None


def test_a13_contract_context_change_invalidates_evidence(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"ok": True})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    current_contract = {"addr": client.contract_address}
    svc = ModelService(
        artifact,
        "m1",
        "v1",
        audit_service=audit,
        registry_context_provider=lambda: current_contract["addr"],
    )

    assert svc.verify(verif)["verified"] is True
    # Switch active registry contract address after verification
    current_contract["addr"] = "0x2222222222222222222222222222222222222222"

    with pytest.raises(ModelLoadError) as exc:
        svc.load_model()
    assert exc.value.error_code == "EVIDENCE_CONTEXT_MISMATCH"
    assert svc.is_loaded is False
    assert svc._authorized_evidence is None


def test_a08_invalidated_verification_evidence_cannot_be_reused(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "model.joblib"
    reg_hash = _make_dummy_joblib(artifact, {"ok": 1})
    client = FakeRegistryClient({("m1", "v1"): reg_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    svc.unload_model()

    # Even if status string were tampered in-memory, missing _authorized_evidence blocks load
    svc.verification_status = "VERIFIED"
    with pytest.raises(ModelLoadError) as exc:
        svc.load_model()
    assert exc.value.error_code == "NOT_VERIFIED"
    assert svc.is_loaded is False


def test_a09_verification_evidence_for_one_model_cannot_authorize_another(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    a1 = tmp_path / "m1.joblib"
    a2 = tmp_path / "m2.joblib"
    h1 = _make_dummy_joblib(a1, {"m": 1})
    _make_dummy_joblib(a2, {"m": 2})
    client = FakeRegistryClient({("m1", "v1"): h1})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(a1, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    # Mutate model identity / path after verification
    svc.model_path = a2
    with pytest.raises(ModelLoadError) as exc:
        svc.load_model()
    assert exc.value.error_code == "EVIDENCE_CONTEXT_MISMATCH"
    assert svc.is_loaded is False


def test_a10_authorized_but_invalid_serialized_content_fails_safely(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    corrupt = tmp_path / "corrupt.joblib"
    corrupt.write_bytes(b"not-a-valid-joblib-pickle-payload")
    corrupt_hash = _sha256_file(corrupt)
    client = FakeRegistryClient({("m1", "v1"): corrupt_hash})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(corrupt, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    with pytest.raises(ModelLoadError) as exc:
        svc.load_model()
    assert exc.value.status == "SYSTEM_ERROR"
    assert exc.value.error_code == "DESERIALIZATION_FAILED"
    assert svc.is_loaded is False
    assert svc.model_pipeline is None


def test_a11_secure_loading_preserves_canonical_prediction_behavior(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    s1_hash = _sha256_file(settings.MODEL_PATH)
    s2_hash = _sha256_file(settings.STAGE2_MODEL_PATH)
    client = FakeRegistryClient({
        (settings.MODEL_ID, settings.MODEL_VERSION): s1_hash,
        (settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION): s2_hash,
    })
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    lock = threading.RLock()
    s1 = ModelService(settings.MODEL_PATH, settings.MODEL_ID, settings.MODEL_VERSION, audit_service=audit, lifecycle_lock=lock)
    s2 = ModelService(settings.STAGE2_MODEL_PATH, settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION, audit_service=audit, lifecycle_lock=lock)

    s1.verify(verif)
    s1.load_model()
    s2.verify(verif)
    s2.load_model()

    hier = HierarchicalService(s1, s2, audit_service=audit, blockchain_client=client, lifecycle_lock=lock)

    df_test = pd.read_csv(settings.TESTING_DATASET_PATH, nrows=20)
    feature_cols = [c for c in df_test.columns if c not in ("id", "label", "attack_cat")]

    direct_s1 = joblib.load(settings.MODEL_PATH)
    direct_s2 = joblib.load(settings.STAGE2_MODEL_PATH)

    queries_before = client.get_query_count()
    for idx in [0, 10, 17]:
        row_dict = df_test.loc[idx, feature_cols].to_dict()
        row_df = pd.DataFrame([row_dict])
        expected_s1 = int(direct_s1.predict(row_df)[0])
        expected_p1 = float(direct_s1.predict_proba(row_df)[0][expected_s1])

        res = hier.predict(row_dict)
        assert res["stage1_code"] == expected_s1
        assert np.isclose(res["stage1_confidence"], round(expected_p1, 4), atol=1e-4)
        if expected_s1 == 1:
            expected_s2 = str(direct_s2.predict(row_df)[0])
            assert res["stage2_invoked"] is True
            assert res["stage2_prediction"] == expected_s2
        else:
            assert res["stage2_invoked"] is False
            assert res["final_prediction"] == "Normal"

    assert client.get_query_count() == queries_before


# =============================================================================
# Finding B Tests (B01 - B08)
# =============================================================================


def test_b01_verification_and_reset_cannot_publish_stale_authorization(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "m.joblib"
    h = _make_dummy_joblib(artifact, {"ok": True})
    base_client = FakeRegistryClient({("m1", "v1"): h})

    entered_rpc = threading.Event()
    release_rpc = threading.Event()

    class SlowClient(FakeRegistryClient):
        def verify_model_against_blockchain(self, model_path: Path, model_id: str, version: str):
            entered_rpc.set()
            assert release_rpc.wait(timeout=5.0)
            return super().verify_model_against_blockchain(model_path, model_id, version)

    slow_client = SlowClient({("m1", "v1"): h})
    verif = VerificationService(blockchain_client=slow_client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_verify = pool.submit(svc.verify, verif)
        assert entered_rpc.wait(timeout=5.0)
        svc.reset_session()
        release_rpc.set()
        v_res = fut_verify.result(timeout=5.0)

    assert v_res["verified"] is False
    assert svc.verification_status == "UNVERIFIED"
    assert svc._authorized_evidence is None
    assert svc.is_loaded is False


def test_b02_loading_and_reset_cannot_publish_invalidated_model(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "m.joblib"
    h = _make_dummy_joblib(artifact, {"ok": True})
    client = FakeRegistryClient({("m1", "v1"): h})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    assert svc.verify(verif)["verified"] is True
    in_deser = threading.Event()
    release_deser = threading.Event()
    real_load = joblib.load

    def slow_load(buf, *args, **kwargs):
        in_deser.set()
        assert release_deser.wait(timeout=5.0)
        return real_load(buf, *args, **kwargs)

    with patch("backend.services.model_service.joblib.load", side_effect=slow_load):
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_load = pool.submit(svc.load_model)
            assert in_deser.wait(timeout=5.0)
            fut_reset = pool.submit(svc.reset_session)
            release_deser.set()
            fut_load.result(timeout=5.0)
            fut_reset.result(timeout=5.0)

    # Reset ran after load released the lock, so model MUST be unloaded & unverified
    assert svc.is_loaded is False
    assert svc.verification_status == "UNVERIFIED"
    assert svc._authorized_evidence is None


def test_b03_concurrent_verification_and_loading_maintain_consistent_state(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    artifact = tmp_path / "m.joblib"
    h = _make_dummy_joblib(artifact, {"ok": True})
    client = FakeRegistryClient({("m1", "v1"): h})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    svc = ModelService(artifact, "m1", "v1", audit_service=audit)

    def worker(i: int):
        if i % 2 == 0:
            svc.verify(verif)
        else:
            try:
                svc.load_model()
            except ModelLoadError:
                pass

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(worker, i) for i in range(12)]
        for f in futures:
            f.result(timeout=10.0)

    if svc.is_loaded:
        assert svc.verification_status == "VERIFIED"
        assert svc._authorized_evidence is not None
        assert svc.model_pipeline == {"ok": True}


def test_b04_security_testing_and_loading_cannot_conflict(tmp_path: Path):
    s1_hash = _sha256_file(settings.MODEL_PATH)
    s2_hash = _sha256_file(settings.STAGE2_MODEL_PATH)
    client = FakeRegistryClient({
        (settings.MODEL_ID, settings.MODEL_VERSION): s1_hash,
        (settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION): s2_hash,
    })
    app = create_app(blockchain_client=client, audit_db_path=str(tmp_path / "audit.db"), auto_verify=False)
    with TestClient(app) as tc:
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_sec = pool.submit(tc.post, "/demo/model-replacement")
            f_load = pool.submit(tc.post, "/model/load?target=stage1")
            r_sec = f_sec.result(timeout=10.0)
            r_load = f_load.result(timeout=10.0)
        assert r_sec.status_code == 200
        assert r_load.status_code in (200, 400)
        status = tc.get("/model/status?target=stage1").json()
        # Either replacement ran last (unloaded HASH_MISMATCH) or load ran before replacement
        assert not (status["is_loaded"] and status["verification_status"] != "VERIFIED")


def test_b05_b06_hierarchical_inference_consistency_and_post_reset_rejection(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    lock = threading.RLock()
    s1_path = tmp_path / "s1.joblib"
    s2_path = tmp_path / "s2.joblib"
    h1 = _make_dummy_joblib(s1_path, "s1")
    h2 = _make_dummy_joblib(s2_path, "s2")
    client = FakeRegistryClient({("s1", "v1"): h1, ("s2", "v1"): h2})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    s1 = ModelService(s1_path, "s1", "v1", audit_service=audit, lifecycle_lock=lock)
    s2 = ModelService(s2_path, "s2", "v1", audit_service=audit, lifecycle_lock=lock)
    s1.verify_and_load(verif)
    s2.verify_and_load(verif)

    entered_predict = threading.Event()
    release_predict = threading.Event()

    class SlowAttackModel:
        classes_ = ["DoS", "Exploits"]

        def predict(self, df):
            entered_predict.set()
            assert release_predict.wait(timeout=5.0)
            return [1]

        def predict_proba(self, df):
            return [[0.1, 0.9]]

    class S2Model:
        classes_ = ["DoS", "Exploits"]

        def predict(self, df):
            return ["DoS"]

        def predict_proba(self, df):
            return [[0.8, 0.2]]

    with lock:
        s1.model_pipeline = SlowAttackModel()
        s2.model_pipeline = S2Model()

    hier = HierarchicalService(s1, s2, audit_service=audit, blockchain_client=client, lifecycle_lock=lock)

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_pred = pool.submit(hier.predict, {"dur": 0.1})
        assert entered_predict.wait(timeout=5.0)
        # Reset while in-flight inference is running
        s1.reset_session()
        s2.reset_session()
        release_predict.set()
        in_flight_res = fut_pred.result(timeout=5.0)

    # In-flight inference completed cleanly with its consistent snapshot
    assert in_flight_res["final_prediction"] == "DoS"
    # Subsequent inference is strictly rejected
    with pytest.raises(ModelNotReadyError):
        hier.predict({"dur": 0.1})


def test_b07_b08_concurrent_lifecycle_no_deadlock_and_no_evidence_leak(tmp_path: Path):
    audit = AuditService(db_path=tmp_path / "audit.db")
    lock = threading.RLock()
    s1_path = tmp_path / "s1.joblib"
    s2_path = tmp_path / "s2.joblib"
    h1 = _make_dummy_joblib(s1_path, {"stage": 1})
    h2 = _make_dummy_joblib(s2_path, {"stage": 2})
    client = FakeRegistryClient({("s1", "v1"): h1, ("s2", "v1"): h2})
    verif = VerificationService(blockchain_client=client, audit_service=audit)
    s1 = ModelService(s1_path, "s1", "v1", audit_service=audit, lifecycle_lock=lock)
    s2 = ModelService(s2_path, "s2", "v1", audit_service=audit, lifecycle_lock=lock)

    # Verify only Stage 1 -> Stage 2 must not inherit evidence
    assert s1.verify(verif)["verified"] is True
    assert s2.verification_status == "UNVERIFIED"
    with pytest.raises(ModelLoadError):
        s2.load_model()

    def op(i: int):
        if i % 3 == 0:
            s1.verify(verif)
        elif i % 3 == 1:
            s2.get_status()
        else:
            s1.reset_session()

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(op, i) for i in range(15)]
        for f in futs:
            f.result(timeout=10.0)


# =============================================================================
# Finding D Tests (D01 - D06)
# =============================================================================


def test_d01_combined_load_reports_both_model_outcomes(tmp_path: Path):
    s1_hash = _sha256_file(settings.MODEL_PATH)
    s2_hash = _sha256_file(settings.STAGE2_MODEL_PATH)
    client = FakeRegistryClient({
        (settings.MODEL_ID, settings.MODEL_VERSION): s1_hash,
        (settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION): s2_hash,
    })
    app = create_app(blockchain_client=client, audit_db_path=str(tmp_path / "audit.db"), auto_verify=False)
    with TestClient(app) as tc:
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        assert tc.post("/model/verify?target=stage2").json()["verified"] is True
        res = tc.post("/model/load")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "LOADED"
        assert body["partial_failure"] is False
        assert body["stage1_ready"] is True
        assert body["stage2_ready"] is True
        assert body["hierarchical_ready"] is True
        assert body["stage2_error"] is None


def test_d02_d03_d04_stage2_integrity_failure_reported_audited_and_blocks_fallback(tmp_path: Path):
    s1_hash = _sha256_file(settings.MODEL_PATH)
    # Register a mismatched hash for Stage 2 so verification fails with HASH_MISMATCH
    client = FakeRegistryClient({
        (settings.MODEL_ID, settings.MODEL_VERSION): s1_hash,
        (settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION): "0" * 64,
    })
    app = create_app(blockchain_client=client, audit_db_path=str(tmp_path / "audit.db"), auto_verify=False)
    with TestClient(app) as tc:
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        s2_v = tc.post("/model/verify?target=stage2").json()
        assert s2_v["status"] == "HASH_MISMATCH"

        load_res = tc.post("/model/load")
        assert load_res.status_code == 200
        body = load_res.json()
        assert body["status"] == "PARTIAL_LOAD"
        assert body["partial_failure"] is True
        assert body["stage1_ready"] is True
        assert body["stage2_ready"] is False
        assert body["hierarchical_ready"] is False
        assert body["stage2_error"]["status"] == "HASH_MISMATCH"
        assert body["stage2_error"]["error_code"] == "HASH_MISMATCH"

        # D03: Audit evidence recorded
        events = tc.get("/audit/events?limit=20").json()["events"]
        blocked_s2 = [
            e for e in events
            if e["event_type"] == "MODEL_LOAD_BLOCKED" and e["model_id"] == settings.STAGE2_MODEL_ID
        ]
        assert len(blocked_s2) >= 1

        # D04: Hierarchical endpoint fails closed and Stage 2 status is HASH_MISMATCH (not ordinary UNVERIFIED)
        hier_res = tc.post("/predict/hierarchical", json={"features": {"dur": 0.1}})
        assert hier_res.status_code == 503
        s2_status = tc.get("/model/status?target=stage2").json()
        assert s2_status["verification_status"] == "HASH_MISMATCH"


def test_d05_unexpected_stage2_exception_not_silently_ignored(tmp_path: Path):
    s1_hash = _sha256_file(settings.MODEL_PATH)
    s2_hash = _sha256_file(settings.STAGE2_MODEL_PATH)
    client = FakeRegistryClient({
        (settings.MODEL_ID, settings.MODEL_VERSION): s1_hash,
        (settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION): s2_hash,
    })
    app = create_app(blockchain_client=client, audit_db_path=str(tmp_path / "audit.db"), auto_verify=False)
    with TestClient(app) as tc:
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        assert tc.post("/model/verify?target=stage2").json()["verified"] is True

        with patch.object(app.state.stage2_model_service, "load_model", side_effect=ValueError("internal secret path /x/y")):
            res = tc.post("/model/load")

        assert res.status_code == 200
        body = res.json()
        assert body["partial_failure"] is True
        assert body["stage1_ready"] is True
        assert body["stage2_ready"] is False
        assert body["hierarchical_ready"] is False
        assert body["stage2_error"]["error_code"] == "STAGE2_UNEXPECTED_LOAD_FAILURE"
        # No raw internal exception string leaked to API user
        assert "/x/y" not in body["stage2_error"]["message"]


def test_d06_legitimate_scenario_reports_partial_failure(tmp_path: Path):
    s1_hash = _sha256_file(settings.MODEL_PATH)
    client = FakeRegistryClient({
        (settings.MODEL_ID, settings.MODEL_VERSION): s1_hash,
        # Stage 2 unregistered -> partial failure in legitimate scenario
    })
    app = create_app(blockchain_client=client, audit_db_path=str(tmp_path / "audit.db"), auto_verify=False)
    with TestClient(app) as tc:
        res = tc.post("/security/test-scenario", json={"scenario": "legitimate"})
        assert res.status_code == 200
        body = res.json()
        assert body["stage1_ready"] is True
        assert body["stage2_ready"] is False
        assert body["hierarchical_ready"] is False
        assert body["partial_failure"] is True
        assert body["action_taken"] == "PARTIAL_AUTHORIZATION"
        assert body["downstream_state"] == "PARTIAL"
        assert body["stage2_error"] is not None
