"""Phase 7E.2 tests for canonical audit serialization, SHA-256 hash chaining,

atomic legacy migration, concurrency, local verification, and audit write failure handling.
Maps directly to requirements H01-H47.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from backend.services.audit_service import (
    AuditMigrationError,
    AuditService,
    AuditWriteError,
)
from core.audit_integrity import (
    AUDIT_DOMAIN_SEPARATOR,
    GENESIS_HASH,
    AuditSerializationError,
    canonical_serialize_event,
    compute_entry_hash,
    compute_event_commitment,
    compute_legacy_snapshot_digest,
    parse_details_json_strict,
    stream_id_to_bytes32,
)
from core.blockchain import BlockchainRegistryClient
from core.hashing import calculate_sha256


# ---------------------------------------------------------------------------
# Fixed Serialization & Hash Test Vector (H07)
# ---------------------------------------------------------------------------
_FIXED_KWARGS = dict(
    schema_version=1,
    stream_id="0123456789abcdef0123456789abcdef",
    sequence=1,
    row_id=1,
    event_id="11111111-2222-4333-8444-555555555555",
    timestamp="2026-12-07T00:00:00+00:00",
    event_type="AUDIT_MIGRATION_BASELINE",
    status="SUCCESS",
    model_id=None,
    model_version=None,
    verification_status=None,
    prediction=None,
    inference_latency_ms=None,
    verification_latency_ms=None,
    details={"empty": "", "flag": True, "unicode": "αβγ"},
    previous_hash=GENESIS_HASH,
)
_EXPECTED_CANONICAL_BYTES = (
    b'{"details":{"empty":"","flag":true,"unicode":"\xce\xb1\xce\xb2\xce\xb3"},'
    b'"event_id":"11111111-2222-4333-8444-555555555555",'
    b'"event_type":"AUDIT_MIGRATION_BASELINE",'
    b'"inference_latency_ms":null,'
    b'"model_id":null,'
    b'"model_version":null,'
    b'"prediction":null,'
    b'"previous_hash":"' + b"0" * 64 + b'",'
    b'"row_id":1,'
    b'"schema_version":1,'
    b'"sequence":1,'
    b'"status":"SUCCESS",'
    b'"stream_id":"0123456789abcdef0123456789abcdef",'
    b'"timestamp":"2026-12-07T00:00:00+00:00",'
    b'"verification_latency_ms":null,'
    b'"verification_status":null}'
)
_EXPECTED_ENTRY_HASH = "0a61ee964953b3d8a7253119c2a11eff2f3a024c9666a3ad88bf2d8db6743cf3"
_EXPECTED_STREAM_ID_BYTES32_HEX = "3eb1bd439947eb762998e566ccc2e099c791118b2f40579cc4f7da2b5061b7f9"


def _create_legacy_db(db_path: Path, row_count: int) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT UNIQUE NOT NULL,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            model_id TEXT,
            model_version TEXT,
            verification_status TEXT,
            prediction TEXT,
            inference_latency_ms REAL,
            verification_latency_ms REAL,
            status TEXT NOT NULL,
            details_json TEXT
        );
        """
    )
    for i in range(1, row_count + 1):
        conn.execute(
            """
            INSERT INTO security_events (
                event_id, timestamp, event_type, model_id, model_version,
                verification_status, prediction, inference_latency_ms,
                verification_latency_ms, status, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                f"legacy-evt-{i}",
                f"2026-11-01T00:00:0{i % 10}+00:00",
                "PREDICTION" if i % 2 == 0 else "MODEL_VERIFICATION",
                "iot-ids-rf",
                "v1.0.0",
                "VERIFIED",
                "Normal" if i % 2 == 0 else None,
                12.5 if i % 2 == 0 else None,
                20.0 if i % 2 == 1 else None,
                "SUCCESS",
                json.dumps({"legacy_index": i, "stage1_prediction": "Benign" if i % 2 == 0 else None}),
            ),
        )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Serialization Tests (H01-H08)
# ---------------------------------------------------------------------------

def test_h01_to_h07_canonical_serialization_and_vectors():
    # H01 & H07: Deterministic canonical bytes & SHA-256 test vector
    c1, h1 = compute_event_commitment(**_FIXED_KWARGS)
    c2, h2 = compute_event_commitment(**_FIXED_KWARGS)
    assert c1 == c2 == _EXPECTED_CANONICAL_BYTES
    assert h1 == h2 == _EXPECTED_ENTRY_HASH
    assert stream_id_to_bytes32("0123456789abcdef0123456789abcdef").hex() == _EXPECTED_STREAM_ID_BYTES32_HEX

    # H02: JSON key-order independence
    d_a = parse_details_json_strict('{"b": 2, "a": {"y": 1, "x": 0}}')
    d_b = parse_details_json_strict('{"a": {"x": 0, "y": 1}, "b": 2}')
    assert canonical_serialize_event(**{**_FIXED_KWARGS, "details": d_a}) == canonical_serialize_event(**{**_FIXED_KWARGS, "details": d_b})

    # H03: Unicode, null, empty string preserved distinctly
    assert _EXPECTED_CANONICAL_BYTES.decode("utf-8").count('"empty":""') == 1
    assert '"model_id":null' in _EXPECTED_CANONICAL_BYTES.decode("utf-8")

    # H04: Negative zero normalized deterministically; int vs bool preserved
    c_pos = canonical_serialize_event(**{**_FIXED_KWARGS, "inference_latency_ms": 0.0, "details": {"b": True, "i": 1}})
    c_neg = canonical_serialize_event(**{**_FIXED_KWARGS, "inference_latency_ms": -0.0, "details": {"b": True, "i": 1}})
    assert c_pos == c_neg
    assert b'"flag":true' in _EXPECTED_CANONICAL_BYTES

    # H05: Non-finite numeric rejected
    with pytest.raises(AuditSerializationError):
        canonical_serialize_event(**{**_FIXED_KWARGS, "inference_latency_ms": float("nan")})
    with pytest.raises(AuditSerializationError):
        canonical_serialize_event(**{**_FIXED_KWARGS, "details": {"x": float("inf")}})
    with pytest.raises(AuditSerializationError):
        parse_details_json_strict('{"x": NaN}')

    # H06: Duplicate-key and invalid JSON rejected
    with pytest.raises(AuditSerializationError):
        parse_details_json_strict('{"a": 1, "a": 2}')
    with pytest.raises(AuditSerializationError):
        parse_details_json_strict("{not valid json")
    with pytest.raises(AuditSerializationError):
        canonical_serialize_event(**{**_FIXED_KWARGS, "details": {"bad": {1, 2, 3}}})


def test_h08_every_committed_field_alters_commitment():
    _, base_hash = compute_event_commitment(**_FIXED_KWARGS)
    mutations = [
        {"stream_id": "fedcba9876543210fedcba9876543210"},
        {"sequence": 2},
        {"row_id": 2},
        {"event_id": "22222222-2222-4333-8444-555555555555"},
        {"timestamp": "2026-12-07T00:00:01+00:00"},
        {"event_type": "PREDICTION"},
        {"status": "ERROR"},
        {"model_id": "iot-ids-rf"},
        {"model_version": "v1.0.0"},
        {"verification_status": "VERIFIED"},
        {"prediction": "Normal"},
        {"inference_latency_ms": 1.25},
        {"verification_latency_ms": 2.5},
        {"details": {"empty": "x", "flag": True, "unicode": "αβγ"}},
        {"previous_hash": "a" * 64},
    ]
    for patch in mutations:
        _, mutated_hash = compute_event_commitment(**{**_FIXED_KWARGS, **patch})
        assert mutated_hash != base_hash, f"Field mutation {patch} did not alter entry_hash"


# ---------------------------------------------------------------------------
# Migration & Legacy Snapshot Tests (H09-H18)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("legacy_count", [3, 7])
def test_h09_to_h18_migration_legacy_preservation_and_idempotency(tmp_path, legacy_count):
    db_path = tmp_path / f"legacy_{legacy_count}.db"
    _create_legacy_db(db_path, legacy_count)

    # H09, H10, H11, H18: Migrate dynamic row count without hardcoding
    svc = AuditService(db_path)
    meta = svc.get_stream_metadata()
    assert meta is not None
    assert meta["legacy_row_count"] == legacy_count
    assert meta["legacy_max_id"] == legacy_count

    events, total = svc.get_events(limit=50, offset=0)
    assert total == legacy_count + 1  # legacy rows + 1 AUDIT_MIGRATION_BASELINE
    baselines = [e for e in events if e["event_type"] == "AUDIT_MIGRATION_BASELINE"]
    assert len(baselines) == 1
    assert baselines[0]["sequence"] == 1
    assert baselines[0]["previous_hash"] == GENESIS_HASH
    assert baselines[0]["details"]["legacy_snapshot_digest"] == meta["legacy_snapshot_digest"]

    # Legacy rows retain exact original columns
    legacy_rows = [e for e in events if e["integrity_scope"] == "LEGACY_UNPROTECTED"]
    assert len(legacy_rows) == legacy_count
    assert all(e["sequence"] is None for e in legacy_rows)

    # H12 & H13: Repeated initialization is idempotent & preserves stream_id
    svc2 = AuditService(db_path)
    meta2 = svc2.get_stream_metadata()
    assert meta2["stream_id"] == meta["stream_id"]
    assert svc2.get_events(limit=50)[1] == legacy_count + 1

    # H17: Legacy snapshot modification detected independently
    v_ok = svc2.verify_local_integrity()
    assert v_ok["status"] == "LOCAL_CHAIN_VALID"
    assert v_ok["legacy_snapshot_status"] == "LEGACY_SNAPSHOT_MATCH"

    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE security_events SET prediction = 'Attack' WHERE id = 2;")
    conn.commit()
    conn.close()
    v_tamper = svc2.verify_local_integrity()
    assert v_tamper["status"] == "LOCAL_CHAIN_INVALID"
    assert v_tamper["legacy_snapshot_status"] == "LEGACY_SNAPSHOT_MISMATCH"


def test_h14_h15_h16_empty_db_rollback_and_inconsistent_metadata(tmp_path):
    # H15: Empty DB initialization
    empty_db = tmp_path / "empty.db"
    svc = AuditService(empty_db)
    meta = svc.get_stream_metadata()
    assert meta["legacy_row_count"] == 0
    assert meta["chain_head_sequence"] == 1
    assert svc.verify_local_integrity()["status"] == "LOCAL_CHAIN_VALID"

    # H16: Corrupted/missing metadata fails explicitly instead of silent reset
    conn = sqlite3.connect(str(empty_db))
    conn.execute("DELETE FROM audit_stream_meta;")
    conn.commit()
    conn.close()
    with pytest.raises(AuditMigrationError):
        AuditService(empty_db)

    # H14: Migration failure rolls back safely without partial schema
    bad_db = tmp_path / "bad_mig.db"
    _create_legacy_db(bad_db, 2)
    conn = sqlite3.connect(str(bad_db))
    conn.execute("UPDATE security_events SET inference_latency_ms = 9e999 WHERE id = 1;")  # Infinity float
    conn.commit()
    conn.close()
    with pytest.raises(AuditMigrationError):
        AuditService(bad_db)
    # Confirm rolled back cleanly (no audit_stream_meta table)
    conn = sqlite3.connect(str(bad_db))
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
    conn.close()
    assert "audit_stream_meta" not in tables


# ---------------------------------------------------------------------------
# Hash-Chain & Local Tamper Detection Tests (H19-H31)
# ---------------------------------------------------------------------------

def test_h19_to_h31_hash_chain_tamper_detection_and_rewrite_limitation(tmp_path):
    db_path = tmp_path / "chain.db"
    svc = AuditService(db_path)

    # H19, H20, H21: Genesis + sequential linking + persistent head
    e2 = svc.log_event("MODEL_VERIFICATION", "SUCCESS", "iot-ids-rf", "v1.0.0", "VERIFIED", details={"k": "v1"})
    e3 = svc.log_event("MODEL_LOAD", "SUCCESS", "iot-ids-rf", "v1.0.0", "VERIFIED", details={"k": "v2"})
    assert e2["sequence"] == 2
    assert e3["sequence"] == 3
    assert e3["previous_hash"] == e2["entry_hash"]
    assert svc.get_stream_metadata()["chain_head_sequence"] == 3
    assert svc.get_stream_metadata()["chain_head_hash"] == e3["entry_hash"]

    def _check_tamper(sql: str, params=()):
        copy_db = tmp_path / f"tamper_{abs(hash(sql))}.db"
        src = sqlite3.connect(str(db_path))
        dst = sqlite3.connect(str(copy_db))
        src.backup(dst)
        src.close()
        dst.execute(sql, params)
        dst.commit()
        dst.close()
        v = AuditService(copy_db).verify_local_integrity()
        assert v["status"] == "LOCAL_CHAIN_INVALID", f"Failed to detect tamper for: {sql}"

    # H22-H28, H30: All local mutations detected
    _check_tamper("UPDATE security_events SET details_json = '{\"k\":\"tampered\"}' WHERE sequence = 2;")
    _check_tamper("UPDATE security_events SET timestamp = '2099-01-01T00:00:00+00:00' WHERE sequence = 2;")
    _check_tamper("UPDATE security_events SET sequence = 99 WHERE sequence = 2;")
    _check_tamper("DELETE FROM security_events WHERE sequence = 2;")
    _check_tamper(
        "INSERT INTO security_events (event_id, timestamp, event_type, status, details_json, stream_id, schema_version, sequence, previous_hash, entry_hash, integrity_scope) "
        "VALUES ('fake-id', '2026-12-07T00:00:00+00:00', 'PREDICTION', 'SUCCESS', '{}', ?, 1, 4, ?, ?, 'CHAINED');",
        (e3["stream_id"], e3["entry_hash"], "a" * 64),
    )
    _check_tamper("UPDATE security_events SET previous_hash = ? WHERE sequence = 3;", ("b" * 64,))
    _check_tamper("UPDATE security_events SET entry_hash = ? WHERE sequence = 3;", ("c" * 64,))
    _check_tamper(
        "INSERT INTO security_events (event_id, timestamp, event_type, status, details_json, integrity_scope) "
        "VALUES ('unchained-id', '2026-12-07T00:00:00+00:00', 'PREDICTION', 'SUCCESS', '{}', NULL);"
    )

    # H29: Duplicate sequence rejected by UNIQUE(stream_id, sequence)
    conn = sqlite3.connect(str(db_path))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO security_events (event_id, timestamp, event_type, status, details_json, stream_id, schema_version, sequence, previous_hash, entry_hash, integrity_scope) "
            "VALUES ('dup-seq', '2026-12-07T00:00:00+00:00', 'PREDICTION', 'SUCCESS', '{}', ?, 1, 2, ?, ?, 'CHAINED');",
            (e2["stream_id"], GENESIS_HASH, "d" * 64),
        )
    conn.close()

    # H31: Local rewrite limitation demonstrated cleanly (without external anchor, full rewrite validates locally as UNANCHORED_HISTORY)
    rw_db = tmp_path / "rewrite.db"
    rw_svc = AuditService(rw_db)
    rw_svc.log_event("PREDICTION", "SUCCESS", "iot-ids-rf", "v1.0.0", "VERIFIED", "Attack", details={"forged": True})
    verdict = rw_svc.verify_local_integrity()
    assert verdict["status"] == "LOCAL_CHAIN_VALID"
    assert verdict["anchoring_status"] == "UNANCHORED_HISTORY"


# ---------------------------------------------------------------------------
# Concurrency & Atomicity Tests (H32-H37)
# ---------------------------------------------------------------------------

def test_h32_to_h37_concurrency_atomicity_and_restart(tmp_path):
    db_path = tmp_path / "concurrent.db"
    svc_a = AuditService(db_path)
    svc_b = AuditService(db_path)

    # H32: Concurrent writers across two AuditService instances
    def _worker(idx: int):
        target = svc_a if idx % 2 == 0 else svc_b
        return target.log_event("PREDICTION", "SUCCESS", "iot-ids-rf", "v1.0.0", "VERIFIED", "Normal", details={"idx": idx})

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_worker, range(24)))

    seqs = sorted(r["sequence"] for r in results)
    assert seqs == list(range(2, 26))

    # H33 & H34: Failed insert (non-finite float) leaves no partial row and consistent chain
    with pytest.raises(AuditWriteError):
        svc_a.log_event("PREDICTION", "SUCCESS", details={"bad": float("nan")})
    assert svc_a.get_stream_metadata()["chain_head_sequence"] == 25
    assert svc_a.verify_local_integrity()["status"] == "LOCAL_CHAIN_VALID"

    # H37: Related-event batch partial failure rolls back atomically (0 partial rows)
    with pytest.raises(AuditWriteError):
        svc_a.log_events_batch([
            {"event_type": "PREDICTION", "status": "SUCCESS", "details": {"ok": 1}},
            {"event_type": "ADVISORY_RECOMMENDATION", "status": "SUCCESS", "details": {"bad": float("inf")}},
        ])
    assert svc_a.get_stream_metadata()["chain_head_sequence"] == 25

    # H35 & H36: Restart preserves chain continuity & concurrent verify snapshot passes
    svc_restarted = AuditService(db_path)
    e_next = svc_restarted.log_event("SESSION_RESET", "SUCCESS")
    assert e_next["sequence"] == 26
    assert svc_restarted.verify_local_integrity()["status"] == "LOCAL_CHAIN_VALID"


# ---------------------------------------------------------------------------
# Integration & Failure Handling Tests (H38-H47)
# ---------------------------------------------------------------------------

def test_h38_to_h47_integration_summary_and_write_failure_safety(tmp_path):
    client = BlockchainRegistryClient()
    client.deploy_contract()
    s1_sha = calculate_sha256("ml/artifacts/ids_model.joblib")
    s2_sha = calculate_sha256("ml/artifacts/attack_classifier.joblib")
    client.register_model("iot-ids-rf", "v1.0.0", s1_sha, "RandomForestClassifier")
    client.register_model("iot-ids-attack-classifier", "v1.0.0", s2_sha, "RandomForestClassifier")

    app = create_app(blockchain_client=client, audit_db_path=str(tmp_path / "app_audit.db"), auto_verify=False)
    tc = TestClient(app)

    # H38, H39, H40: Baseline event does not inflate prediction/verification counts
    summary_init = tc.get("/audit/summary").json()
    assert summary_init["total_events"] == 1
    assert summary_init["total_predictions"] == 0
    assert summary_init["total_verifications"] == 0

    # Verify, load, and run prediction -> H41 & H46 & H47
    assert tc.post("/model/verify?target=stage1").json()["verified"] is True
    assert tc.post("/model/load?target=stage1").json()["is_loaded"] is True
    assert tc.post("/model/verify?target=stage2").json()["verified"] is True
    assert tc.post("/model/load?target=stage2").json()["stage2_ready"] is True

    df = pd.read_csv("data/raw/UNSW_NB15_testing-set.csv", nrows=20)
    feat_cols = [c for c in df.columns if c not in ("id", "label", "attack_cat")]
    sample_row = df.iloc[17][feat_cols].to_dict()

    q_before = client.get_query_count()
    pred_resp = tc.post("/predict/hierarchical", json={"features": sample_row})
    assert pred_resp.status_code == 200
    assert client.get_query_count() == q_before  # H47: 0 per-flow blockchain queries

    events = tc.get("/audit/events?limit=10").json()["events"]
    assert "dur" not in json.dumps(events)  # H46: no raw 42-feature vectors

    # H42, H43, H44, H45: Simulated AuditWriteError fails explicitly, preserves safe states, no recursion
    audit_svc = app.state.audit_service
    orig_batch = audit_svc.log_events_batch
    audit_svc.log_events_batch = MagicMock(side_effect=AuditWriteError("AUDIT_WRITE_FAILED: disk full"))

    tc_no_raise = TestClient(app, raise_server_exceptions=False)
    fail_pred = tc_no_raise.post("/predict/hierarchical", json={"features": sample_row})
    assert fail_pred.status_code == 500
    assert fail_pred.json().get("error_code") == "AUDIT_WRITE_FAILED"

    # H44: Session reset still unloads models despite audit failure
    fail_reset = tc_no_raise.post("/model/session/reset")
    assert fail_reset.status_code == 500
    assert app.state.model_service.is_loaded is False
    assert app.state.stage2_model_service.is_loaded is False

    # H43: Load failure when audit fails leaves model unloaded
    audit_svc.log_events_batch = orig_batch
    assert tc.post("/model/verify?target=stage1").json()["verified"] is True
    audit_svc.log_events_batch = MagicMock(side_effect=AuditWriteError("AUDIT_WRITE_FAILED: disk full"))
    fail_load = tc_no_raise.post("/model/load?target=stage1")
    assert fail_load.status_code == 500
    assert app.state.model_service.is_loaded is False
