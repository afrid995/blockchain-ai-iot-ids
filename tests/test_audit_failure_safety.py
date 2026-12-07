"""Fault-injection and test-isolation safety tests (F01-F12) for Phase 7E.2."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from web3 import EthereumTesterProvider

from backend.config import settings
from backend.main import create_app
from backend.services.audit_service import AuditMigrationError, AuditService, AuditWriteError
from core.audit_integrity import AuditSerializationError
from core.blockchain import BlockchainRegistryClient
from core.hashing import calculate_sha256

SAMPLE_FLOW_RECORD = {
    "dur": 0.121478,
    "proto": "tcp",
    "service": "-",
    "state": "FIN",
    "spkts": 6,
    "dpkts": 4,
    "sbytes": 258,
    "dbytes": 172,
    "rate": 74.08749,
    "sttl": 252,
    "dttl": 254,
    "sload": 14158.94238,
    "dload": 8495.365234,
    "sloss": 0,
    "dloss": 0,
    "sinpkt": 24.2956,
    "dinpkt": 8.375,
    "sjit": 30.177547,
    "djit": 11.830604,
    "swin": 255,
    "stcpb": 621772692,
    "dtcpb": 2202533631,
    "dwin": 255,
    "tcprtt": 0.0,
    "synack": 0.0,
    "ackdat": 0.0,
    "smean": 43,
    "dmean": 43,
    "trans_depth": 0,
    "response_body_len": 0,
    "ct_srv_src": 1,
    "ct_state_ttl": 0,
    "ct_dst_ltm": 1,
    "ct_src_dport_ltm": 1,
    "ct_dst_sport_ltm": 1,
    "ct_dst_src_ltm": 1,
    "is_ftp_login": 0,
    "ct_ftp_cmd": 0,
    "ct_flw_http_mthd": 0,
    "ct_src_ltm": 1,
    "ct_srv_dst": 1,
    "is_sm_ips_ports": 0,
}


def _build_verified_app(tmp_path: Path, *, register_stage2: bool = True):
    provider = EthereumTesterProvider()
    bc = BlockchainRegistryClient(provider=provider)
    bc.deploy_contract(deployment_file=None)
    bc.register_model(
        settings.MODEL_ID,
        settings.MODEL_VERSION,
        calculate_sha256(settings.MODEL_PATH),
        settings.ALGORITHM,
    )
    if register_stage2:
        bc.register_model(
            settings.STAGE2_MODEL_ID,
            settings.STAGE2_MODEL_VERSION,
            calculate_sha256(settings.STAGE2_MODEL_PATH),
            settings.STAGE2_ALGORITHM,
        )
    app = create_app(
        blockchain_client=bc,
        audit_db_path=str(tmp_path / "fault_audit.db"),
        auto_verify=False,
    )
    return app


def test_f01_verification_audit_write_failure_grants_no_authorization(tmp_path: Path):
    """F01: Failed MODEL_VERIFICATION audit write returns 500 and leaves model unverified."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: simulated verification log failure"),
        ):
            res = client.post("/model/verify?target=stage1")
        assert res.status_code == 500
        assert res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert app.state.model_service.verification_status == "UNVERIFIED"
        assert app.state.model_service._authorized_evidence is None
        assert app.state.model_service.is_loaded is False

        load_res = client.post("/model/load?target=stage1")
        assert load_res.status_code == 400


def test_f02_verification_failure_audit_write_failure_returns_500_without_recursion(tmp_path: Path):
    """F02: Failed MODEL_VERIFICATION_FAILURE audit write returns 500 without recursive logging."""
    app = _build_verified_app(tmp_path, register_stage2=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: simulated failure log error"),
        ) as mock_log:
            res = client.post("/model/verify?target=stage2")
        assert res.status_code == 500
        assert res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        # Called once by VerificationService.verify; NOT called again by generic_exception_handler
        assert mock_log.call_count == 1
        assert app.state.stage2_model_service.verification_status == "UNVERIFIED"
        assert app.state.stage2_model_service._authorized_evidence is None


def test_f03_reverify_audit_write_failure_does_not_publish_new_result(tmp_path: Path):
    """F03: Failed audit write during re-verification does not overwrite last_verification_result."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        ok_res = client.post("/model/verify?target=stage1")
        assert ok_res.status_code == 200
        first_ts = app.state.model_service.last_verified_at

        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: re-verify write failed"),
        ):
            fail_res = client.post("/model/verify?target=stage1")
        assert fail_res.status_code == 500
        assert fail_res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert app.state.model_service.last_verified_at == first_ts


def test_f04_model_load_audit_write_failure_keeps_pipeline_unloaded(tmp_path: Path):
    """F04: Failed MODEL_LOAD audit write keeps model_pipeline=None and is_loaded=False."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.post("/model/verify?target=stage1").status_code == 200
        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: load write failure"),
        ):
            load_res = client.post("/model/load?target=stage1")
        assert load_res.status_code == 500
        assert load_res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert app.state.model_service.is_loaded is False
        assert app.state.model_service.model_pipeline is None

        pred_res = client.post("/predict", json={"features": SAMPLE_FLOW_RECORD})
        assert pred_res.status_code == 503


def test_f05_stage2_load_audit_write_failure_keeps_stage2_unloaded(tmp_path: Path):
    """F05: Failed Stage 2 MODEL_LOAD audit write keeps stage2 unloaded in combined /model/load."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.post("/model/verify?target=stage1").status_code == 200
        assert client.post("/model/verify?target=stage2").status_code == 200

        orig_log = app.state.audit_service.log_event

        def fail_on_stage2_load(*args, **kwargs):
            if kwargs.get("event_type") == "MODEL_LOAD" and kwargs.get("model_id") == settings.STAGE2_MODEL_ID:
                raise AuditWriteError("AUDIT_WRITE_FAILED: stage2 load write failure")
            return orig_log(*args, **kwargs)

        with patch.object(app.state.audit_service, "log_event", side_effect=fail_on_stage2_load):
            load_res = client.post("/model/load")
        assert load_res.status_code == 500
        assert load_res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert app.state.stage2_model_service.is_loaded is False
        assert app.state.stage2_model_service.model_pipeline is None


def test_f06_predict_audit_write_failure_returns_500_without_prediction(tmp_path: Path):
    """F06: Failed PREDICTION audit write returns HTTP 500 and withholds inference output."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.post("/model/verify?target=stage1").status_code == 200
        assert client.post("/model/load?target=stage1").status_code == 200
        before_count = app.state.audit_service.get_summary()["total_events"]

        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: prediction log failure"),
        ):
            res = client.post("/predict", json={"features": SAMPLE_FLOW_RECORD})
        assert res.status_code == 500
        assert res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert "prediction" not in res.json()
        assert app.state.audit_service.get_summary()["total_events"] == before_count


def test_f07_hierarchical_batch_audit_failure_rolls_back_atomically(tmp_path: Path):
    """F07: Failed hierarchical audit batch rolls back both PREDICTION and ADVISORY_RECOMMENDATION."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.post("/model/verify?target=stage1").status_code == 200
        assert client.post("/model/verify?target=stage2").status_code == 200
        assert client.post("/model/load").status_code == 200
        before_count = app.state.audit_service.get_summary()["total_events"]

        with patch.object(
            app.state.audit_service,
            "log_events_batch",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: hierarchical batch failure"),
        ):
            res = client.post("/predict/hierarchical", json={"features": SAMPLE_FLOW_RECORD})
        assert res.status_code == 500
        assert res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert app.state.audit_service.get_summary()["total_events"] == before_count


def test_f08_session_reset_audit_failure_still_unloads_models_fail_closed(tmp_path: Path):
    """F08: Failed SESSION_RESET audit write still unloads both models fail-closed before returning 500."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        assert client.post("/model/verify?target=stage1").status_code == 200
        assert client.post("/model/verify?target=stage2").status_code == 200
        assert client.post("/model/load").status_code == 200
        assert app.state.model_service.is_loaded is True

        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: reset log failure"),
        ):
            res = client.post("/model/session/reset")
        assert res.status_code == 500
        assert res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert app.state.model_service.is_loaded is False
        assert app.state.stage2_model_service.is_loaded is False
        assert app.state.model_service.verification_status == "UNVERIFIED"


def test_f09_corrupted_stream_meta_raises_audit_write_error_cleanly(tmp_path: Path):
    """F09: Corrupted chain_head_hash in audit_stream_meta blocks appends with AuditWriteError."""
    db_path = tmp_path / "corrupt_meta.db"
    svc = AuditService(db_path=db_path)
    svc.log_event(event_type="SYSTEM_CHECK", status="INFO", details={"ok": True})

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE audit_stream_meta SET chain_head_hash = ? WHERE id = 1", ("f" * 64,))
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditWriteError, match="AUDIT_WRITE_FAILED"):
        svc.log_event(event_type="SYSTEM_CHECK", status="INFO", details={"ok": False})


def test_f10_empty_db_with_preexisting_meta_raises_migration_error(tmp_path: Path):
    """F10: Empty security_events with pre-existing audit_stream_meta raises AuditMigrationError."""
    db_path = tmp_path / "bad_migration.db"
    svc = AuditService(db_path=db_path)
    del svc
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("DELETE FROM security_events")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditMigrationError):
        AuditService(db_path=db_path)


def test_f11_test_db_isolation_guard_blocks_operational_audit_db():
    """F11: Pytest session guard blocks default AuditService(), create_app(), and raw sqlite3.connect."""
    with pytest.raises(RuntimeError, match="TEST_DB_ISOLATION_VIOLATION"):
        AuditService()

    with pytest.raises(RuntimeError, match="TEST_DB_ISOLATION_VIOLATION"):
        create_app(blockchain_client=None, auto_verify=False)

    with pytest.raises(RuntimeError, match="TEST_DB_ISOLATION_VIOLATION"):
        sqlite3.connect(str(settings.AUDIT_DB_PATH))


def test_f12_generic_exception_handler_skips_recursive_audit_logging(tmp_path: Path):
    """F12: AuditWriteError handled by generic_exception_handler does not trigger APP_ERROR logging."""
    app = _build_verified_app(tmp_path)
    with TestClient(app, raise_server_exceptions=False) as client:
        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: handler check"),
        ) as mock_log:
            res = client.post("/model/verify?target=stage1")
        assert res.status_code == 500
        assert res.json()["error_code"] == "AUDIT_WRITE_FAILED"
        assert mock_log.call_count == 1


def test_tamper_detection_remains_fail_closed_when_audit_write_fails(tmp_path: Path):
    """Tamper detection during verify() and load_model() still invalidates fail-closed on AuditWriteError."""
    tampered_artifact = tmp_path / "tampered_ids.joblib"
    tampered_artifact.write_bytes(Path(settings.MODEL_PATH).read_bytes())

    provider = EthereumTesterProvider()
    bc = BlockchainRegistryClient(provider=provider)
    bc.deploy_contract(deployment_file=None)
    bc.register_model(
        settings.MODEL_ID,
        settings.MODEL_VERSION,
        calculate_sha256(tampered_artifact),
        settings.ALGORITHM,
    )
    app = create_app(
        blockchain_client=bc,
        audit_db_path=str(tmp_path / "tamper_fail_audit.db"),
        auto_verify=False,
    )
    app.state.model_service.model_path = tampered_artifact

    with TestClient(app, raise_server_exceptions=False) as client:
        # 1. Verify and load legitimate copy, then tamper artifact on disk and re-verify under AuditWriteError
        assert client.post("/model/verify?target=stage1").status_code == 200
        assert client.post("/model/load?target=stage1").status_code == 200
        assert app.state.model_service.is_loaded is True

        tampered_artifact.write_bytes(b"corrupted-model-bytes")
        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: tamper verify log failed"),
        ):
            v_res = client.post("/model/verify?target=stage1")
        assert v_res.status_code == 500
        assert app.state.model_service.is_loaded is False
        assert app.state.model_service._authorized_evidence is None
        assert app.state.model_service.verification_status == "UNVERIFIED"

        # 2. Authorize legitimate hash, tamper on disk before load_model(), and fail MODEL_LOAD_BLOCKED audit write
        tampered_artifact.write_bytes(Path(settings.MODEL_PATH).read_bytes())
        assert client.post("/model/verify?target=stage1").status_code == 200
        tampered_artifact.write_bytes(b"tampered-after-verify")
        with patch.object(
            app.state.audit_service,
            "log_event",
            side_effect=AuditWriteError("AUDIT_WRITE_FAILED: tamper load_blocked log failed"),
        ):
            l_res = client.post("/model/load?target=stage1")
        assert l_res.status_code == 500
        assert app.state.model_service.is_loaded is False
        assert app.state.model_service._authorized_evidence is None
        assert app.state.model_service.verification_status == "HASH_MISMATCH"


def test_batch_rollback_after_first_row_insertion_attempt(tmp_path: Path):
    """Mid-batch failure after the first INSERT rolls back the entire SQLite transaction cleanly."""
    db_path = tmp_path / "batch_rollback.db"
    svc = AuditService(db_path=db_path)
    before_head = svc.get_stream_metadata()["chain_head_sequence"]
    before_total = svc.get_summary()["total_events"]

    from core import audit_integrity

    orig_commit = audit_integrity.compute_event_commitment
    calls = {"n": 0}

    def fail_on_second_row(**kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise AuditSerializationError("simulated failure after first row INSERT")
        return orig_commit(**kwargs)

    with patch("backend.services.audit_service.compute_event_commitment", side_effect=fail_on_second_row):
        with pytest.raises(AuditWriteError, match="AUDIT_WRITE_FAILED"):
            svc.log_events_batch([
                {"event_type": "PREDICTION", "status": "SUCCESS", "details": {"step": 1}},
                {"event_type": "ADVISORY_RECOMMENDATION", "status": "SUCCESS", "details": {"step": 2}},
            ])

    assert svc.get_stream_metadata()["chain_head_sequence"] == before_head
    assert svc.get_summary()["total_events"] == before_total
    assert svc.verify_local_integrity()["status"] == "LOCAL_CHAIN_VALID"
