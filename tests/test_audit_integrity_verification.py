"""Phase 7E.4 independent verification & tampering detection tests (V01-V25)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest
from web3 import EthereumTesterProvider

from backend.services.audit_integrity_service import (
    AuditIntegrityOperationError,
    AuditIntegrityService,
)
from backend.services.audit_service import AuditService
from core.audit_anchor_client import AuditAnchorClient
from core.audit_integrity import GENESIS_HASH, compute_event_commitment


def _setup_isolated_integrity(tmp_path: Path, *, legacy_rows: int = 0):
    db_path = tmp_path / "audit.db"
    if legacy_rows > 0:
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
        for i in range(1, legacy_rows + 1):
            conn.execute(
                "INSERT INTO security_events (event_id, timestamp, event_type, status, details_json) VALUES (?, ?, ?, ?, ?);",
                (f"leg-{i}", f"2026-11-01T00:00:0{i % 10}+00:00", "PREDICTION", "SUCCESS", json.dumps({"i": i})),
            )
        conn.commit()
        conn.close()

    svc = AuditService(db_path=db_path)
    svc.log_event("MODEL_VERIFICATION", "SUCCESS", model_id="iot-ids-rf", verification_status="VERIFIED")
    svc.log_event("PREDICTION", "SUCCESS", model_id="iot-ids-rf", prediction="Normal")

    provider = EthereumTesterProvider()
    client = AuditAnchorClient(provider=provider)
    dep_meta = client.deploy_contract(deployment_file=None)
    trust_path = tmp_path / "audit_trust_context.json"
    integrity = AuditIntegrityService(
        audit_service=svc,
        anchor_client=client,
        trust_context_path=trust_path,
        deployment_metadata=dep_meta,
    )
    return db_path, svc, provider, client, dep_meta, trust_path, integrity


def _rewrite_fraudulent_local_chain(db_path: Path, target_seq: int, new_details: str) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            "UPDATE security_events SET details_json = ? WHERE sequence = ?;",
            (new_details, target_seq),
        )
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
            conn.execute(
                "UPDATE security_events SET previous_hash = ?, entry_hash = ? WHERE id = ?;",
                (prev, h, r["id"]),
            )
            prev = h
        conn.execute(
            "UPDATE audit_stream_meta SET chain_head_hash = ? WHERE id = 1;",
            (prev,),
        )
        conn.commit()
    finally:
        conn.close()


def test_v01_to_v03_and_v22_valid_states_and_unanchored_rewrite_limitation(tmp_path: Path):
    db_path, svc, _, _, _, _, integrity = _setup_isolated_integrity(tmp_path)
    integrity.initialize_trust_context()

    # V01: Valid local chain with no blockchain anchors
    v1 = integrity.verify_integrity()
    assert v1["overall_status"] == "NO_ANCHORS"
    assert v1["local_chain_status"] == "LOCAL_CHAIN_VALID"
    assert v1["blockchain_verification_status"] == "NO_ANCHORS"
    assert v1["pending_chained_count"] == 3

    # V22: Unanchored local rewrite limitation (no anchors exist yet)
    _rewrite_fraudulent_local_chain(db_path, 2, '{"tampered_unanchored":true}')
    v_unanchored_rewrite = integrity.verify_integrity()
    assert v_unanchored_rewrite["local_chain_status"] == "LOCAL_CHAIN_VALID"
    assert v_unanchored_rewrite["overall_status"] == "NO_ANCHORS"

    # V02: Valid anchored history
    anc = integrity.anchor_pending()
    assert anc["anchored"] is True
    v2 = integrity.verify_integrity()
    assert v2["overall_status"] == "VERIFIED_ANCHORED_HISTORY"
    assert v2["pending_chained_count"] == 0
    assert v2["verified_through_sequence"] == 3

    # V03: Valid anchored prefix with pending events
    svc.log_event("PREDICTION", "SUCCESS", model_id="iot-ids-rf", prediction="Attack")
    v3 = integrity.verify_integrity()
    assert v3["overall_status"] == "PENDING_UNANCHORED_HISTORY"
    assert v3["verified_through_sequence"] == 3
    assert v3["local_head_sequence"] == 4
    assert v3["pending_chained_count"] == 1


@pytest.mark.parametrize("tamper_mode", ["details", "timestamp", "row_id", "delete", "insert", "sequence", "truncate"])
def test_v04_to_v09_and_v11_tamper_detection_on_anchored_history(tmp_path: Path, tamper_mode: str):
    db_path, _, _, _, _, _, integrity = _setup_isolated_integrity(tmp_path)
    integrity.initialize_trust_context()
    integrity.anchor_pending()

    conn = sqlite3.connect(str(db_path))
    try:
        if tamper_mode == "details":
            conn.execute("UPDATE security_events SET details_json = '{\"evil\":1}' WHERE sequence = 2;")
        elif tamper_mode == "timestamp":
            conn.execute("UPDATE security_events SET timestamp = '2099-01-01T00:00:00+00:00' WHERE sequence = 2;")
        elif tamper_mode == "row_id":
            conn.execute("UPDATE security_events SET id = id + 1000 WHERE sequence = 2;")
        elif tamper_mode == "delete":
            conn.execute("DELETE FROM security_events WHERE sequence = 2;")
        elif tamper_mode == "insert":
            conn.execute(
                """
                INSERT INTO security_events (
                    event_id, timestamp, event_type, status, details_json,
                    stream_id, schema_version, sequence, previous_hash, entry_hash, integrity_scope
                ) VALUES ('inj-1', '2026-12-07T00:00:00+00:00', 'PREDICTION', 'SUCCESS', '{}',
                          (SELECT stream_id FROM audit_stream_meta WHERE id=1), 1, 99, ?, ?, 'CHAINED');
                """,
                ("a" * 64, "b" * 64),
            )
        elif tamper_mode == "sequence":
            conn.execute("UPDATE security_events SET sequence = 5 WHERE sequence = 3;")
        elif tamper_mode == "truncate":
            conn.execute("DELETE FROM security_events WHERE sequence = 3;")
            conn.execute("UPDATE audit_stream_meta SET chain_head_sequence = 2 WHERE id = 1;")
        conn.commit()
    finally:
        conn.close()

    verdict = integrity.verify_integrity()
    assert verdict["overall_status"] == "TAMPERING_DETECTED"
    assert len(verdict["mismatches"]) >= 1

    # V23: Invalid local chain cannot be anchored
    with pytest.raises(AuditIntegrityOperationError) as exc:
        integrity.anchor_pending()
    assert exc.value.error_code in ("LOCAL_CHAIN_INVALID", "ANCHORED_HISTORY_MISMATCH")


def test_v10_and_v24_fraudulent_chain_rewrite_caught_by_blockchain_and_blocks_anchoring(tmp_path: Path):
    db_path, svc, _, _, _, _, integrity = _setup_isolated_integrity(tmp_path)
    integrity.initialize_trust_context()
    integrity.anchor_pending()

    # V10: Fraudulent complete local rewrite of details + hashes + audit_stream_meta
    _rewrite_fraudulent_local_chain(db_path, 2, '{"fraudulent_rewrite":true}')
    verdict = integrity.verify_integrity()
    assert verdict["local_chain_status"] == "LOCAL_CHAIN_VALID"
    assert verdict["blockchain_verification_status"] == "TAMPERING_DETECTED"
    assert verdict["overall_status"] == "TAMPERING_DETECTED"

    # V24: Existing anchored-history mismatch blocks new anchor submission
    svc.log_event("PREDICTION", "SUCCESS", prediction="Normal")
    with pytest.raises(AuditIntegrityOperationError) as exc:
        integrity.anchor_pending()
    assert exc.value.error_code == "ANCHORED_HISTORY_MISMATCH"


def test_v12_to_v20_trust_context_and_blockchain_mismatch_scenarios(tmp_path: Path):
    db_path, svc, provider, client, dep_meta, trust_path, integrity = _setup_isolated_integrity(tmp_path)

    # V14: Missing independent trust reference
    v_not_init = integrity.verify_integrity()
    assert v_not_init["overall_status"] == "TRUST_NOT_INITIALIZED"

    integrity.initialize_trust_context()
    integrity.anchor_pending()

    # V15: Corrupted trust reference
    saved_trust = trust_path.read_text(encoding="utf-8")
    trust_path.write_text("{corrupt_json", encoding="utf-8")
    v_corrupt = integrity.verify_integrity()
    assert v_corrupt["overall_status"] == "TRUST_CONTEXT_MISMATCH"
    assert v_corrupt["trust_context_status"] == "TRUST_CONTEXT_CORRUPTED"
    trust_path.write_text(saved_trust, encoding="utf-8")

    # V12 & V13: Divergent DB / stream identity mismatch
    div_db = tmp_path / "divergent.db"
    div_svc = AuditService(db_path=div_db)
    div_integrity = AuditIntegrityService(div_svc, client, trust_path, dep_meta)
    v_div = div_integrity.verify_integrity()
    assert v_div["overall_status"] == "TRUST_CONTEXT_MISMATCH"
    assert v_div["trust_context_status"] == "TRUST_CONTEXT_MISMATCH"

    # V16 & V18: Wrong contract address / fresh empty contract
    fresh_client = AuditAnchorClient(provider=provider)
    fresh_meta = fresh_client.deploy_contract(deployment_file=None)
    wrong_contract_int = AuditIntegrityService(svc, fresh_client, trust_path, fresh_meta)
    v_wrong_addr = wrong_contract_int.verify_integrity()
    assert v_wrong_addr["overall_status"] == "TRUST_CONTEXT_MISMATCH"

    # V17: Runtime bytecode mismatch
    t_data = json.loads(saved_trust)
    t_data["deployment_context"]["runtime_bytecode_sha256"] = "f" * 64
    trust_path.write_text(json.dumps(t_data), encoding="utf-8")
    assert integrity.verify_integrity()["overall_status"] == "TRUST_CONTEXT_MISMATCH"
    trust_path.write_text(saved_trust, encoding="utf-8")

    # V19: Previously trusted anchor missing after reset
    reset_provider = EthereumTesterProvider()
    reset_client = AuditAnchorClient(provider=reset_provider)
    reset_meta = reset_client.deploy_contract(deployment_file=None)
    # Bypass deployment mismatch to directly test missing anchor rollback check
    t_reset = json.loads(saved_trust)
    t_reset["deployment_context"].update({
        "contract_address": reset_meta["contract_address"],
        "chain_id": reset_meta["chain_id"],
        "genesis_block_hash": reset_meta["genesis_block_hash"],
        "runtime_bytecode_sha256": reset_meta["runtime_bytecode_sha256"],
        "owner_address": reset_meta["owner_address"],
        "deployment_tx_hash": reset_meta["deployment_tx_hash"],
        "deployment_block_number": reset_meta["deployment_block_number"],
        "deployment_block_hash": reset_meta["deployment_block_hash"],
    })
    trust_path.write_text(json.dumps(t_reset), encoding="utf-8")
    reset_int = AuditIntegrityService(svc, reset_client, trust_path, reset_meta)
    v_rollback = reset_int.verify_integrity()
    assert v_rollback["overall_status"] == "TRUST_CONTEXT_MISMATCH"
    assert v_rollback["trust_context_status"] == "ANCHOR_ROLLBACK_DETECTED"

    # V20: Previously trusted checkpoint hash mismatch
    trust_path.write_text(saved_trust, encoding="utf-8")
    t_bad_cp = json.loads(saved_trust)
    t_bad_cp["highest_confirmed_checkpoint"]["chain_head_hash"] = "e" * 64
    trust_path.write_text(json.dumps(t_bad_cp), encoding="utf-8")
    assert integrity.verify_integrity()["overall_status"] == "TRUST_CONTEXT_MISMATCH"
    trust_path.write_text(saved_trust, encoding="utf-8")

    # V25: Blockchain unavailable distinguished from tampering
    unavail_client = AuditAnchorClient(rpc_url="http://127.0.0.1:65432", contract_address=dep_meta["contract_address"])
    unavail_int = AuditIntegrityService(svc, unavail_client, trust_path, dep_meta)
    v_unavail = unavail_int.verify_integrity()
    assert v_unavail["overall_status"] == "BLOCKCHAIN_UNAVAILABLE"
    assert v_unavail["local_chain_status"] == "LOCAL_CHAIN_VALID"


def test_v21_legacy_snapshot_modification_after_baseline_anchor_detected(tmp_path: Path):
    db_path, _, _, _, _, _, integrity = _setup_isolated_integrity(tmp_path, legacy_rows=5)
    integrity.initialize_trust_context()
    integrity.anchor_pending()

    v_ok = integrity.verify_integrity()
    assert v_ok["overall_status"] == "VERIFIED_ANCHORED_HISTORY"
    assert v_ok["legacy_snapshot_status"] == "LEGACY_SNAPSHOT_ANCHORED"

    # Modify a legacy row -> detected as LEGACY_SNAPSHOT_MISMATCH & TAMPERING_DETECTED
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE security_events SET details_json = '{\"tampered\":1}' WHERE id = 1;")
        conn.commit()
    finally:
        conn.close()

    v_tampered = integrity.verify_integrity()
    assert v_tampered["legacy_snapshot_status"] == "LEGACY_SNAPSHOT_MISMATCH"
    assert v_tampered["overall_status"] == "TAMPERING_DETECTED"
