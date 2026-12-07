"""Phase 7D.14 Backend Regression Tests: Full-History Audit Summary (Finding F).

Covers scenarios F01-F10, F15-F16 using isolated disposable SQLite databases.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.services.audit_service import AuditService


class CountingFakeBlockchain:
    def __init__(self) -> None:
        self.contract_address = "0x1111111111111111111111111111111111111111"
        self.queries = 0

    def is_connected(self) -> bool:
        return True

    def get_query_count(self) -> int:
        return self.queries


def test_f01_empty_audit_database(tmp_path: Path):
    app = create_app(
        blockchain_client=CountingFakeBlockchain(),
        audit_db_path=str(tmp_path / "empty_audit.db"),
        auto_verify=False,
    )
    with TestClient(app) as tc:
        res = tc.get("/audit/summary")
        assert res.status_code == 200
        body = res.json()
        assert body == {
            "total_events": 1,  # AUDIT_MIGRATION_BASELINE
            "total_predictions": 0,
            "benign_predictions": 0,
            "attack_predictions": 0,
            "other_predictions": 0,
            "total_verifications": 0,
            "successful_verifications": 0,
            "failed_verifications": 0,
            "summary_scope": "complete_audit_history",
        }


def test_f02_f04_f05_f06_f07_f09_f10_f15_f16_summary_accuracy_and_isolation(tmp_path: Path):
    db_path = tmp_path / "audit.db"
    bc = CountingFakeBlockchain()
    app = create_app(blockchain_client=bc, audit_db_path=str(db_path), auto_verify=False)
    audit: AuditService = app.state.audit_service

    # Insert 15 Benign predictions + 10 Attack predictions + 10 Advisory events + 2 unknown predictions
    for i in range(15):
        audit.log_event(
            event_type="PREDICTION",
            status="SUCCESS",
            model_id="iot-ids-rf",
            model_version="v1.0.0",
            verification_status="VERIFIED",
            prediction="Normal",
            inference_latency_ms=10.5,
            details={"stage1_prediction": "Benign", "stage1_code": 0},
        )
    for i in range(10):
        pred_ev = audit.log_event(
            event_type="PREDICTION",
            status="SUCCESS",
            model_id="iot-ids-rf",
            model_version="v1.0.0",
            verification_status="VERIFIED",
            prediction="DoS",
            inference_latency_ms=25.0,
            details={"stage1_prediction": "Attack", "stage1_code": 1, "stage2_prediction": "DoS"},
        )
        # Advisory must NOT double-count predictions (F04)
        audit.log_event(
            event_type="ADVISORY_RECOMMENDATION",
            status="SUCCESS",
            model_id="iot-ids-attack-classifier",
            model_version="v1.0.0",
            verification_status="VERIFIED",
            prediction="DoS",
            details={"prediction_event_id": pred_ev["event_id"], "category": "DoS"},
        )

    # Historical / unknown prediction formats (F06)
    audit.log_event(
        event_type="PREDICTION",
        status="SUCCESS",
        prediction="UnrecognizedLegacyLabel",
        details={"custom": "legacy"},
    )
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            INSERT INTO security_events (
                event_id, timestamp, event_type, model_id, model_version,
                verification_status, prediction, inference_latency_ms,
                verification_latency_ms, status, details_json
            ) VALUES (?, ?, 'PREDICTION', 'iot-ids-rf', 'v1.0.0', 'VERIFIED', NULL, NULL, NULL, 'SUCCESS', ?);
            """,
            (str(uuid.uuid4()), "2026-01-01T00:00:00+00:00", "{invalid-json"),
        )

    # Verification events & non-verification load events (F07)
    audit.log_event(
        event_type="MODEL_VERIFICATION",
        status="SUCCESS",
        verification_status="VERIFIED",
    )
    audit.log_event(
        event_type="MODEL_VERIFICATION_FAILURE",
        status="WARNING",
        verification_status="HASH_MISMATCH",
    )
    # Load / blocked events must NOT inflate verification counts
    audit.log_event(event_type="MODEL_LOAD", status="SUCCESS", verification_status="VERIFIED")
    audit.log_event(event_type="MODEL_LOAD_BLOCKED", status="WARNING", verification_status="UNVERIFIED")

    with TestClient(app) as tc:
        queries_before = bc.get_query_count()
        # Query filtered/paginated events first (F09, F10, F16)
        page_res = tc.get("/audit/events?limit=10&offset=0&event_type=MODEL_LOAD")
        assert page_res.status_code == 200
        assert len(page_res.json()["events"]) == 1

        sum_res = tc.get("/audit/summary")
        assert sum_res.status_code == 200
        s = sum_res.json()

        # 1 baseline + 15 benign + 10 attack + 10 advisory + 2 unknown + 2 verif + 2 load = 42 events
        assert s["total_events"] == 42
        # 15 + 10 + 2 = 27 predictions (> 10-row page, advisories excluded)
        assert s["total_predictions"] == 27
        assert s["benign_predictions"] == 15
        assert s["attack_predictions"] == 10
        assert s["other_predictions"] == 2
        assert s["total_verifications"] == 2
        assert s["successful_verifications"] == 1
        assert s["failed_verifications"] == 1
        assert s["summary_scope"] == "complete_audit_history"

        # F15: Zero blockchain queries and zero new audit events written
        assert bc.get_query_count() == queries_before
        assert tc.get("/audit/summary").json()["total_events"] == 42


def test_f03_summary_handles_more_than_2000_events(tmp_path: Path):
    db_path = tmp_path / "large_audit.db"
    audit = AuditService(db_path=db_path)

    # Bulk insert 2,150 rows directly into disposable test DB
    rows = []
    for i in range(1200):
        rows.append((
            str(uuid.uuid4()),
            "2026-01-01T00:00:00+00:00",
            "PREDICTION",
            "iot-ids-rf",
            "v1.0.0",
            "VERIFIED",
            "Benign",
            5.0,
            None,
            "SUCCESS",
            json.dumps({"stage1_prediction": "Benign", "stage1_code": 0}),
        ))
    for i in range(950):
        rows.append((
            str(uuid.uuid4()),
            "2026-01-01T00:00:00+00:00",
            "PREDICTION",
            "iot-ids-rf",
            "v1.0.0",
            "VERIFIED",
            "Exploits",
            8.0,
            None,
            "SUCCESS",
            json.dumps({"stage1_prediction": "Attack", "stage1_code": 1}),
        ))

    with sqlite3.connect(str(db_path)) as conn:
        conn.executemany(
            """
            INSERT INTO security_events (
                event_id, timestamp, event_type, model_id, model_version,
                verification_status, prediction, inference_latency_ms,
                verification_latency_ms, status, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            rows,
        )

    app = create_app(
        blockchain_client=CountingFakeBlockchain(),
        audit_db_path=str(db_path),
        auto_verify=False,
    )
    with TestClient(app) as tc:
        res = tc.get("/audit/summary")
        assert res.status_code == 200
        s = res.json()
        assert s["total_events"] == 2151  # 2150 + AUDIT_MIGRATION_BASELINE
        assert s["total_predictions"] == 2150
        assert s["benign_predictions"] == 1200
        assert s["attack_predictions"] == 950
        assert s["other_predictions"] == 0


def test_f08_f17_streaming_summary_and_independent_cross_check(tmp_path: Path):
    """Independently cross-check AuditService.get_summary() against raw SQLite fixtures,
    including missing/invalid latency values and ground-truth isolation.
    """
    db_path = tmp_path / "cross_check.db"
    audit = AuditService(db_path=db_path)

    # Independent expected tallies (includes 1 AUDIT_MIGRATION_BASELINE event)
    expected = {
        "total_events": 1,
        "total_predictions": 0,
        "benign_predictions": 0,
        "attack_predictions": 0,
        "other_predictions": 0,
        "total_verifications": 0,
        "successful_verifications": 0,
        "failed_verifications": 0,
    }

    # Add 600 benign predictions (exceeds 500-row fetchmany batch) with missing/None latencies
    for _ in range(600):
        audit.log_event(
            event_type="PREDICTION",
            status="SUCCESS",
            prediction="Normal",
            inference_latency_ms=None,
            details={"stage1_prediction": "Benign", "stage1_code": 0},
        )
        expected["total_events"] += 1
        expected["total_predictions"] += 1
        expected["benign_predictions"] += 1

    # Add 30 attack predictions + 30 advisories (advisories must not double-count)
    for _ in range(30):
        audit.log_event(
            event_type="PREDICTION",
            status="SUCCESS",
            prediction="Fuzzers",
            inference_latency_ms=12.3,
            details={"stage1_prediction": "Attack", "stage1_code": 1, "stage2_prediction": "Fuzzers"},
        )
        expected["total_events"] += 1
        expected["total_predictions"] += 1
        expected["attack_predictions"] += 1

        audit.log_event(
            event_type="ADVISORY_RECOMMENDATION",
            status="SUCCESS",
            prediction="Fuzzers",
            details={"category": "Fuzzers"},
        )
        expected["total_events"] += 1

    # Add 2 verifications (1 success, 1 failure)
    audit.log_event(event_type="MODEL_VERIFICATION", status="SUCCESS", verification_status="VERIFIED")
    audit.log_event(event_type="MODEL_VERIFICATION_FAILURE", status="WARNING", verification_status="HASH_MISMATCH")
    expected["total_events"] += 2
    expected["total_verifications"] += 2
    expected["successful_verifications"] += 1
    expected["failed_verifications"] += 1

    actual = audit.get_summary()
    for k, v in expected.items():
        assert actual[k] == v, f"Mismatch for {k}: {actual[k]} != {v}"
    assert actual["summary_scope"] == "complete_audit_history"
