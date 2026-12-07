"""Phase 7E.4 REST API & End-to-End Controlled Validation tests (P01-P20)."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest
from fastapi.testclient import TestClient
from web3 import EthereumTesterProvider

from backend.config import settings
from backend.main import create_app
from core.audit_anchor_client import AuditAnchorClient, AuditAnchorError
from core.audit_integrity import GENESIS_HASH, compute_event_commitment
from core.blockchain import BlockchainRegistryClient
from core.hashing import calculate_sha256


def _build_api_app(tmp_path: Path, *, disconnected_bc: bool = False):
    provider = EthereumTesterProvider()
    if disconnected_bc:
        bc_client = None
        anchor_client = None
        dep_meta = None
    else:
        bc_client = BlockchainRegistryClient(provider=provider)
        bc_client.deploy_contract(deployment_file=None)
        bc_client.register_model(
            settings.MODEL_ID,
            settings.MODEL_VERSION,
            calculate_sha256(settings.MODEL_PATH),
            settings.ALGORITHM,
        )
        bc_client.register_model(
            settings.STAGE2_MODEL_ID,
            settings.STAGE2_MODEL_VERSION,
            calculate_sha256(settings.STAGE2_MODEL_PATH),
            settings.STAGE2_ALGORITHM,
        )
        anchor_client = AuditAnchorClient(provider=provider)
        dep_meta = anchor_client.deploy_contract(deployment_file=None)

    db_path = tmp_path / "api_audit.db"
    trust_path = tmp_path / "audit_trust_context.json"
    app = create_app(
        blockchain_client=bc_client,
        audit_db_path=str(db_path),
        auto_verify=False,
        anchor_client=anchor_client,
        audit_trust_context_path=str(trust_path),
        audit_deployment_metadata=dep_meta,
    )
    return app, db_path, trust_path, bc_client, anchor_client, dep_meta


def test_p01_to_p11_audit_integrity_and_anchor_endpoints(tmp_path: Path):
    app, _, trust_path, bc_client, anchor_client, _ = _build_api_app(tmp_path)
    tc = TestClient(app)

    # P01 & P02: Before trust initialization -> TRUST_NOT_INITIALIZED; read-only submits 0 tx
    q0 = anchor_client.query_count
    st_uninit = tc.get("/audit/integrity/status")
    assert st_uninit.status_code == 200
    assert st_uninit.json()["overall_status"] == "TRUST_NOT_INITIALIZED"
    assert st_uninit.json()["is_cached"] is True

    ver_uninit = tc.post("/audit/integrity/verify")
    assert ver_uninit.status_code == 200
    assert ver_uninit.json()["overall_status"] == "TRUST_NOT_INITIALIZED"
    assert anchor_client.get_anchor_count(app.state.audit_service.get_stream_metadata()["stream_id"]) == 0

    # Initialize trust context
    app.state.audit_integrity_service.initialize_trust_context()

    # P03: Manual anchor submission endpoint
    anc_res = tc.post("/audit/anchors")
    assert anc_res.status_code == 200
    anc_data = anc_res.json()
    assert anc_data["anchored"] is True
    assert anc_data["anchor_index"] == 1
    assert anc_data["transaction_status"] == "CONFIRMED"

    # P11: No pending records behavior
    no_pend = tc.post("/audit/anchors")
    assert no_pend.status_code == 409
    assert no_pend.json()["error_code"] == "NO_PENDING_EVENTS"

    # P02: Verified anchored history after manual anchor
    ver_ok = tc.post("/audit/integrity/verify")
    assert ver_ok.status_code == 200
    assert ver_ok.json()["overall_status"] == "VERIFIED_ANCHORED_HISTORY"
    assert ver_ok.json()["is_cached"] is False

    # P04 & P05: List and retrieve specific anchor record by local_anchor_id
    lst = tc.get("/audit/anchors").json()
    assert lst["total"] == 1
    lid = lst["anchors"][0]["local_anchor_id"]
    one = tc.get(f"/audit/anchors/{lid}")
    assert one.status_code == 200
    assert one.json()["local_anchor_id"] == lid
    assert one.json()["transaction_status"] == "CONFIRMED"

    # P06: Unknown anchor identifier -> 404
    assert tc.get("/audit/anchors/does-not-exist").status_code == 404

    # P07: Trust context mismatch response
    saved = trust_path.read_text(encoding="utf-8")
    bad = json.loads(saved)
    bad["expected_stream_id"] = "0" * 32
    trust_path.write_text(json.dumps(bad), encoding="utf-8")
    v_mis = tc.post("/audit/integrity/verify").json()
    assert v_mis["overall_status"] == "TRUST_CONTEXT_MISMATCH"
    a_mis = tc.post("/audit/anchors")
    assert a_mis.status_code == 409
    assert a_mis.json()["error_code"] == "TRUST_CONTEXT_MISMATCH"
    trust_path.write_text(saved, encoding="utf-8")

    # P10: Confirmation uncertainty response
    app.state.audit_service.log_event("PREDICTION", "SUCCESS", prediction="Normal")
    with patch.object(
        anchor_client,
        "confirm_anchor_tx",
        side_effect=AuditAnchorError("ANCHOR_RECEIPT_TIMEOUT", "timeout", details={"tx_hash": "0x" + "11" * 32}),
    ):
        unc_res = tc.post("/audit/anchors")
    assert unc_res.status_code == 504
    assert unc_res.json()["error_code"] == "CONFIRMATION_UNCERTAIN"

    # P08: Blockchain unavailable response
    app_no_bc, _, _, _, _, _ = _build_api_app(tmp_path / "no_bc", disconnected_bc=True)
    app_no_bc.state.audit_integrity_service.trust_manager.save_atomic(json.loads(saved))
    # Align stream_id with no_bc DB
    no_bc_trust = json.loads(saved)
    no_bc_trust["expected_stream_id"] = app_no_bc.state.audit_service.get_stream_metadata()["stream_id"]
    app_no_bc.state.audit_integrity_service.trust_manager.save_atomic(no_bc_trust)
    tc_nobc = TestClient(app_no_bc)
    v_nobc = tc_nobc.post("/audit/integrity/verify").json()
    assert v_nobc["overall_status"] == "BLOCKCHAIN_UNAVAILABLE"
    a_nobc = tc_nobc.post("/audit/anchors")
    assert a_nobc.status_code == 503
    assert a_nobc.json()["error_code"] == "AUDIT_BLOCKCHAIN_UNAVAILABLE"


def test_p12_to_p20_existing_invariants_and_zero_per_flow_queries(tmp_path: Path):
    app, _, _, bc_client, anchor_client, _ = _build_api_app(tmp_path)
    tc = TestClient(app)
    app.state.audit_integrity_service.initialize_trust_context()

    # P15 & P16: Existing model verification, loading, and strict hierarchical fallback preserved
    assert tc.post("/model/verify?target=stage1").json()["verified"] is True
    assert tc.post("/model/load?target=stage1").json()["is_loaded"] is True
    assert tc.post("/model/verify?target=stage2").json()["verified"] is True
    assert tc.post("/model/load?target=stage2").json()["stage2_ready"] is True

    df = pd.read_csv("data/raw/UNSW_NB15_testing-set.csv", nrows=20)
    feat_cols = [c for c in df.columns if c not in ("id", "label", "attack_cat")]
    sample_row = df.iloc[17][feat_cols].to_dict()

    # P18 & P19: Zero per-flow blockchain queries and zero blockchain calls on audit append
    q_bc_before = bc_client.get_query_count()
    q_ac_before = anchor_client.query_count
    pred = tc.post("/predict/hierarchical", json={"features": sample_row})
    assert pred.status_code == 200
    assert bc_client.get_query_count() == q_bc_before
    assert anchor_client.query_count == q_ac_before

    # P12, P13, P17: Existing audit events, summary, and raw feature exclusion preserved
    ev_resp = tc.get("/audit/events?limit=20").json()
    assert ev_resp["total"] >= 5
    assert "dur" not in json.dumps(ev_resp["events"])
    sum_resp = tc.get("/audit/summary").json()
    assert sum_resp["total_predictions"] == 1

    # P20: Read-only endpoints never submit transactions
    cnt_before = anchor_client.get_anchor_count(app.state.audit_service.get_stream_metadata()["stream_id"])
    tc.get("/audit/integrity/status")
    tc.get("/audit/anchors")
    assert anchor_client.get_anchor_count(app.state.audit_service.get_stream_metadata()["stream_id"]) == cnt_before

    # P14: AuditWriteError still returns HTTP 500 AUDIT_WRITE_FAILED
    tc_nr = TestClient(app, raise_server_exceptions=False)
    with patch.object(app.state.audit_service, "log_events_batch", side_effect=Exception("unused")):
        pass
    from backend.services.audit_service import AuditWriteError
    with patch.object(app.state.audit_service, "log_events_batch", side_effect=AuditWriteError("AUDIT_WRITE_FAILED: sim")):
        fail_pred = tc_nr.post("/predict/hierarchical", json={"features": sample_row})
    assert fail_pred.status_code == 500
    assert fail_pred.json()["error_code"] == "AUDIT_WRITE_FAILED"


def test_p09_and_end_to_end_controlled_validation_with_timings(tmp_path: Path):
    """Section 28 & 30: Full E2E isolated workflow, restart, fraudulent rewrite detection, and timings."""
    app, db_path, trust_path, bc_client, anchor_client, dep_meta = _build_api_app(tmp_path)
    tc = TestClient(app)

    # 1-2: Initialize trust context
    app.state.audit_integrity_service.initialize_trust_context()

    # 3-4: Generate events & verify valid unanchored history
    app.state.audit_service.log_event("MODEL_VERIFICATION", "SUCCESS", model_id="iot-ids-rf")
    app.state.audit_service.log_event("MODEL_LOAD", "SUCCESS", model_id="iot-ids-rf")
    t0 = time.perf_counter()
    snap = app.state.audit_service.get_integrity_verification_snapshot()
    local_recompute_ms = (time.perf_counter() - t0) * 1000.0
    assert snap["local_chain_status"] == "LOCAL_CHAIN_VALID"
    assert tc.post("/audit/integrity/verify").json()["overall_status"] == "NO_ANCHORS"

    # 5-7: Submit first manual anchor & verify
    t1 = time.perf_counter()
    a1 = tc.post("/audit/anchors").json()
    first_anchor_ms = (time.perf_counter() - t1) * 1000.0
    assert a1["anchor_index"] == 1
    assert tc.post("/audit/integrity/verify").json()["overall_status"] == "VERIFIED_ANCHORED_HISTORY"

    # 8-11: Append additional events, verify pending suffix, submit second anchor, verify both
    app.state.audit_service.log_event("PREDICTION", "SUCCESS", prediction="Attack")
    v_pend = tc.post("/audit/integrity/verify").json()
    assert v_pend["overall_status"] == "PENDING_UNANCHORED_HISTORY"
    assert v_pend["pending_chained_count"] == 1

    t2 = time.perf_counter()
    a2 = tc.post("/audit/anchors").json()
    subsequent_anchor_ms = (time.perf_counter() - t2) * 1000.0
    assert a2["anchor_index"] == 2

    t3 = time.perf_counter()
    v_both = tc.post("/audit/integrity/verify").json()
    full_verify_ms = (time.perf_counter() - t3) * 1000.0
    assert v_both["overall_status"] == "VERIFIED_ANCHORED_HISTORY"
    assert v_both["latest_anchor_index"] == 2

    # 12-13: Restart backend app with same isolated DB, trust ref, and anchor client
    app_restarted = create_app(
        blockchain_client=bc_client,
        audit_db_path=str(db_path),
        auto_verify=False,
        anchor_client=anchor_client,
        audit_trust_context_path=str(trust_path),
        audit_deployment_metadata=dep_meta,
    )
    tc_r = TestClient(app_restarted)
    assert tc_r.post("/audit/integrity/verify").json()["overall_status"] == "VERIFIED_ANCHORED_HISTORY"

    # 14-17: Fraudulently rewrite anchored event + hashes + meta -> local valid, blockchain TAMPERING_DETECTED (P09)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("UPDATE security_events SET details_json = '{\"fraud\":true}' WHERE sequence = 2;")
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM security_events WHERE integrity_scope = 'CHAINED' ORDER BY sequence ASC;"
            ).fetchall()
        ]
        prev = GENESIS_HASH
        for r in rows:
            _, h = compute_event_commitment(
                schema_version=int(r["schema_version"]),
                stream_id=r["stream_id"],
                sequence=int(r["sequence"]),
                row_id=int(r["id"]),
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                event_type=r["event_type"],
                status=r["status"],
                model_id=r["model_id"],
                model_version=r["model_version"],
                verification_status=r["verification_status"],
                prediction=r["prediction"],
                inference_latency_ms=r["inference_latency_ms"],
                verification_latency_ms=r["verification_latency_ms"],
                details=json.loads(r["details_json"]),
                previous_hash=prev,
            )
            conn.execute("UPDATE security_events SET previous_hash = ?, entry_hash = ? WHERE id = ?;", (prev, h, r["id"]))
            prev = h
        conn.execute("UPDATE audit_stream_meta SET chain_head_hash = ? WHERE id = 1;", (prev,))
        conn.commit()
    finally:
        conn.close()

    verdict = tc_r.post("/audit/integrity/verify").json()
    assert verdict["local_chain_status"] == "LOCAL_CHAIN_VALID"
    assert verdict["blockchain_verification_status"] == "TAMPERING_DETECTED"
    assert verdict["overall_status"] == "TAMPERING_DETECTED"
    assert local_recompute_ms >= 0 and first_anchor_ms > 0 and subsequent_anchor_ms > 0 and full_verify_ms > 0
