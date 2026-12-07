"""Phase 7E.4 manual anchoring lifecycle & recovery tests (A01-A25)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from web3 import EthereumTesterProvider

from backend.config import settings
from backend.services.audit_integrity_service import (
    AuditIntegrityOperationError,
    AuditIntegrityService,
)
from backend.services.audit_service import AuditService
from core.audit_anchor_client import AuditAnchorClient, AuditAnchorError
from core.audit_integrity import GENESIS_HASH


def _build_env(tmp_path: Path):
    db_path = tmp_path / "anchor_lifecycle.db"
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
    integrity.initialize_trust_context()
    return db_path, svc, provider, client, dep_meta, trust_path, integrity


def test_a01_to_a08_a19_and_a24_anchoring_progression_idempotency_and_concurrency(tmp_path: Path):
    _, svc, _, client, _, trust_path, integrity = _build_env(tmp_path)

    # A01 & A05: First manual anchor covers exact snapshot (sequence 3)
    a1 = integrity.anchor_pending()
    assert a1["anchored"] is True
    assert a1["anchor_index"] == 1
    assert a1["committed_sequence"] == 3
    assert a1["previous_anchor_hash"] == GENESIS_HASH
    assert a1["transaction_status"] == "CONFIRMED"

    # A06 & A07: No pending events -> explicit NO_PENDING_EVENTS, zero new transactions
    tx_count_before = client.get_anchor_count(a1["stream_id"])
    with pytest.raises(AuditIntegrityOperationError) as exc_nopend:
        integrity.anchor_pending()
    assert exc_nopend.value.error_code == "NO_PENDING_EVENTS"
    assert client.get_anchor_count(a1["stream_id"]) == tx_count_before

    # A02, A03, A04, A19: Append while anchoring -> confirmed coverage stops at snapshot; new appends remain pending
    svc.log_event("PREDICTION", "SUCCESS", prediction="Attack")  # seq 4
    orig_confirm = client.confirm_anchor_tx

    def confirm_and_append_during_wait(*args, **kwargs):
        # Simulate concurrent event arriving while waiting for receipt
        svc.log_event("PREDICTION", "SUCCESS", prediction="Normal")  # seq 5
        return orig_confirm(*args, **kwargs)

    with patch.object(client, "confirm_anchor_tx", side_effect=confirm_and_append_during_wait):
        a2 = integrity.anchor_pending()
    assert a2["anchor_index"] == 2
    assert a2["committed_sequence"] == 4
    assert a2["previous_anchor_hash"] == a1["chain_head_hash"]

    ver = integrity.verify_integrity()
    assert ver["verified_through_sequence"] == 4
    assert ver["local_head_sequence"] == 5
    assert ver["pending_chained_count"] == 1
    assert ver["overall_status"] == "PENDING_UNANCHORED_HISTORY"

    # A24: Historical confirmed checkpoint #1 remains retrievable
    hist1 = client.get_anchor(a1["stream_id"], 1)
    assert hist1["committed_sequence"] == 3 and hist1["chain_head_hash"] == a1["chain_head_hash"]

    # A08: Concurrent anchor requests cannot conflict
    entered = threading.Event()
    release = threading.Event()
    orig_sub = client.submit_anchor_tx

    def slow_submit(*args, **kwargs):
        entered.set()
        release.wait(timeout=3.0)
        return orig_sub(*args, **kwargs)

    results = {}

    def worker():
        results["first"] = integrity.anchor_pending()

    with patch.object(client, "submit_anchor_tx", side_effect=slow_submit):
        t = threading.Thread(target=worker)
        t.start()
        assert entered.wait(timeout=2.0)
        with pytest.raises(AuditIntegrityOperationError) as exc_conc:
            integrity.anchor_pending()
        assert exc_conc.value.error_code == "CONCURRENT_ANCHOR_IN_PROGRESS"
        release.set()
        t.join(timeout=5.0)
    assert results["first"]["anchor_index"] == 3
    assert results["first"]["committed_sequence"] == 5


def test_a09_to_a16_a20_and_a21_reconciliation_and_crash_recovery(tmp_path: Path):
    _, svc, _, client, dep_meta, trust_path, integrity = _build_env(tmp_path)
    stream_id = svc.get_stream_metadata()["stream_id"]

    # A09, A10, A12, A21: Receipt timeout persists CONFIRMATION_UNCERTAIN with tx_hash and blocks resubmission
    with patch.object(
        client,
        "confirm_anchor_tx",
        side_effect=AuditAnchorError(
            "ANCHOR_RECEIPT_TIMEOUT",
            "Timed out",
            details={"tx_hash": "0x" + "12" * 32},
        ),
    ):
        with pytest.raises(AuditIntegrityOperationError) as exc_unc:
            integrity.anchor_pending()
        assert exc_unc.value.error_code == "CONFIRMATION_UNCERTAIN"

    rows, _ = svc.list_anchors()
    assert len(rows) == 1
    assert rows[0]["transaction_status"] == "CONFIRMATION_UNCERTAIN"
    assert rows[0]["transaction_hash"] is not None  # A09: tx_hash persisted

    # Simulate restart + reconciliation on next anchor_pending() when transaction was actually mined on-chain
    svc.log_event("PREDICTION", "SUCCESS", prediction="Attack")  # seq 4
    restarted = AuditIntegrityService(svc, client, trust_path, dep_meta)
    a2 = restarted.anchor_pending()  # reconciles anchor #1 to CONFIRMED, then anchors seq 4 as #2
    assert a2["anchor_index"] == 2 and a2["committed_sequence"] == 4
    all_rows, _ = svc.list_anchors()
    assert sum(1 for r in all_rows if r["transaction_status"] == "CONFIRMED") == 2

    # A11: Pending tx during reconciliation blocks duplicate resubmission
    svc.log_event("PREDICTION", "SUCCESS", prediction="Normal")  # seq 5
    svc.create_prepared_anchor(
        local_anchor_id="pending-anchor-1",
        stream_id=stream_id,
        stream_key=json.loads(trust_path.read_text())["expected_stream_key"],
        contract_address=dep_meta["contract_address"],
        chain_id=dep_meta["chain_id"],
        deployment_context_id=json.loads(trust_path.read_text())["deployment_context"]["deployment_context_id"],
        expected_anchor_index=3,
        committed_sequence=5,
        chain_head_hash=svc.get_stream_metadata()["chain_head_hash"],
        previous_anchor_hash=a2["chain_head_hash"],
        schema_version=1,
    )
    svc.update_anchor_lifecycle("pending-anchor-1", transaction_hash="0x" + "aa" * 32, transaction_status="SUBMITTED")
    with patch.object(client, "get_transaction_status", return_value={"state": "PENDING"}):
        with pytest.raises(AuditIntegrityOperationError) as exc_pend:
            restarted.anchor_pending()
        assert exc_pend.value.error_code == "CONFIRMATION_UNCERTAIN"
    svc.update_anchor_lifecycle("pending-anchor-1", transaction_status="FAILED", error_code="TEST_CLEANUP")

    # A13 & A20: Failed receipt marks FAILED and does not fabricate coverage
    with patch.object(
        client,
        "submit_anchor_tx",
        return_value={
            "tx_hash": "0x" + "bb" * 32,
            "stream_id": stream_id,
            "stream_id_bytes32": json.loads(trust_path.read_text())["expected_stream_key"],
            "committed_sequence": 5,
            "chain_head_hash": svc.get_stream_metadata()["chain_head_hash"],
            "previous_anchor_hash": a2["chain_head_hash"],
            "schema_version": 1,
            "sender": dep_meta["owner_address"],
        },
    ), patch.object(
        client,
        "confirm_anchor_tx",
        side_effect=AuditAnchorError("ANCHOR_RECEIPT_FAILED", "Receipt status=0"),
    ):
        with pytest.raises(AuditIntegrityOperationError) as exc_fail:
            restarted.anchor_pending()
        assert exc_fail.value.error_code == "ANCHOR_RECEIPT_FAILED"
    assert json.loads(trust_path.read_text())["highest_confirmed_checkpoint"]["anchor_index"] == 2

    # A14 & A16: Interrupted trust reference update after on-chain confirmation recovers cleanly
    with patch.object(
        restarted.trust_manager,
        "update_highest_checkpoint",
        side_effect=AuditIntegrityOperationError("TRUST_REFERENCE_PERSISTENCE_FAILED", "Disk full", http_status=500),
    ):
        with pytest.raises(AuditIntegrityOperationError) as exc_tr:
            restarted.anchor_pending()
        assert exc_tr.value.error_code == "TRUST_REFERENCE_PERSISTENCE_FAILED"

    # Restarted service reconciles local CONFIRMED row #3 into trust_ref automatically
    svc.log_event("PREDICTION", "SUCCESS", prediction="Attack")  # seq 6
    restarted2 = AuditIntegrityService(svc, client, trust_path, dep_meta)
    a4 = restarted2.anchor_pending()
    assert a4["anchor_index"] == 4
    assert json.loads(trust_path.read_text())["highest_confirmed_checkpoint"]["anchor_index"] == 4


def test_a17_a18_a22_a23_and_a25_trust_safety_locks_and_operational_isolation(tmp_path: Path):
    _, svc, _, client, dep_meta, trust_path, integrity = _build_env(tmp_path)
    a1 = integrity.anchor_pending()

    # A17: Trusted checkpoint cannot move backward
    with pytest.raises(AuditIntegrityOperationError) as exc_back:
        integrity.trust_manager.update_highest_checkpoint({
            "anchor_index": 0,
            "committed_sequence": 1,
            "chain_head_hash": a1["chain_head_hash"],
            "previous_anchor_hash": GENESIS_HASH,
            "schema_version": 1,
        })
    assert exc_back.value.error_code == "TRUST_CONTEXT_MISMATCH"

    # A18: Unexpected on-chain checkpoint mismatch during PREPARED recovery raises TRUST_CONTEXT_MISMATCH
    svc.log_event("PREDICTION", "SUCCESS", prediction="Attack")  # seq 4
    stream_id = a1["stream_id"]
    client.submit_anchor(stream_id, 4, "dd" * 32, a1["chain_head_hash"])
    svc.create_prepared_anchor(
        local_anchor_id="prep-conflict",
        stream_id=stream_id,
        stream_key=json.loads(trust_path.read_text())["expected_stream_key"],
        contract_address=dep_meta["contract_address"],
        chain_id=dep_meta["chain_id"],
        deployment_context_id=json.loads(trust_path.read_text())["deployment_context"]["deployment_context_id"],
        expected_anchor_index=2,
        committed_sequence=4,
        chain_head_hash=svc.get_stream_metadata()["chain_head_hash"],
        previous_anchor_hash=a1["chain_head_hash"],
        schema_version=1,
    )
    with pytest.raises(AuditIntegrityOperationError) as exc_unexp:
        integrity.anchor_pending()
    assert exc_unexp.value.error_code == "TRUST_CONTEXT_MISMATCH"

    # A22: AuditService._write_lock is NOT held during anchor RPC submit/confirm
    svc2 = AuditService(db_path=tmp_path / "lock_check.db")
    svc2.log_event("PREDICTION", "SUCCESS", prediction="Normal")
    c2 = AuditAnchorClient(provider=EthereumTesterProvider())
    d2 = c2.deploy_contract(deployment_file=None)
    int2 = AuditIntegrityService(svc2, c2, tmp_path / "trust2.json", d2)
    int2.initialize_trust_context()
    orig_tx = c2.submit_anchor_tx

    def assert_write_lock_not_held(*args, **kwargs):
        # Verify ordinary audit append works concurrently without blocking
        svc2.log_event("PREDICTION", "SUCCESS", prediction="Normal")
        return orig_tx(*args, **kwargs)

    with patch.object(c2, "submit_anchor_tx", side_effect=assert_write_lock_not_held):
        int2.anchor_pending()

    # A25: Operational trust reference path is untouched and guarded
    assert not settings.AUDIT_TRUST_CONTEXT_PATH.exists()
    with pytest.raises(RuntimeError, match="TEST_TRUST_ISOLATION_VIOLATION"):
        from backend.services.audit_integrity_service import TrustReferenceManager
        TrustReferenceManager(settings.AUDIT_TRUST_CONTEXT_PATH)


def test_forged_confirmed_anchor_row_and_prepared_without_hash_safety(tmp_path: Path):
    """Forged CONFIRMED SQLite row cannot advance trust_ref; PREPARED without tx_hash preserves uncertainty."""
    db_path, svc, _, client, dep_meta, trust_path, integrity = _build_env(tmp_path)
    stream_id = svc.get_stream_metadata()["stream_id"]
    tref = json.loads(trust_path.read_text(encoding="utf-8"))

    # 1. Insert forged CONFIRMED row in SQLite audit_anchors when chain has 0 anchors
    svc.create_prepared_anchor(
        local_anchor_id="forged-confirmed-1",
        stream_id=stream_id,
        stream_key=tref["expected_stream_key"],
        contract_address=dep_meta["contract_address"],
        chain_id=dep_meta["chain_id"],
        deployment_context_id=tref["deployment_context"]["deployment_context_id"],
        expected_anchor_index=1,
        committed_sequence=3,
        chain_head_hash=svc.get_stream_metadata()["chain_head_hash"],
        previous_anchor_hash=GENESIS_HASH,
        schema_version=1,
    )
    svc.update_anchor_lifecycle("forged-confirmed-1", transaction_status="CONFIRMED", transaction_hash="0x" + "ff" * 32)

    # verify_integrity() must NOT report VERIFIED_ANCHORED_HISTORY from forged local CONFIRMED row
    v = integrity.verify_integrity()
    assert v["overall_status"] == "NO_ANCHORS"
    # anchor_pending() reconciliation rejects forged local CONFIRMED row against on-chain absence
    with pytest.raises(AuditIntegrityOperationError) as exc_forged:
        integrity.anchor_pending()
    assert exc_forged.value.error_code == "TRUST_CONTEXT_MISMATCH"

    # Clean forged row and verify PREPARED without tx_hash stays CONFIRMATION_UNCERTAIN when absent on-chain
    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM audit_anchors;")
    conn.commit()
    conn.close()

    svc.create_prepared_anchor(
        local_anchor_id="prep-no-hash",
        stream_id=stream_id,
        stream_key=tref["expected_stream_key"],
        contract_address=dep_meta["contract_address"],
        chain_id=dep_meta["chain_id"],
        deployment_context_id=tref["deployment_context"]["deployment_context_id"],
        expected_anchor_index=1,
        committed_sequence=3,
        chain_head_hash=svc.get_stream_metadata()["chain_head_hash"],
        previous_anchor_hash=GENESIS_HASH,
        schema_version=1,
    )
    with pytest.raises(AuditIntegrityOperationError) as exc_prep_unc:
        integrity.anchor_pending()
    assert exc_prep_unc.value.error_code == "CONFIRMATION_UNCERTAIN"
    assert svc.get_anchor_record("prep-no-hash")["transaction_status"] == "CONFIRMATION_UNCERTAIN"

    # 3. allow_existing_anchors=True verifies and adopts valid existing anchor
    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM audit_anchors;")
    conn.commit()
    conn.close()
    integrity2_trust = tmp_path / "adopted_trust.json"
    client.submit_anchor(stream_id, 3, svc.get_stream_metadata()["chain_head_hash"], GENESIS_HASH)
    integ_adopt = AuditIntegrityService(svc, client, integrity2_trust, dep_meta)
    adopted = integ_adopt.initialize_trust_context(allow_existing_anchors=True)
    assert adopted["highest_confirmed_checkpoint"]["anchor_index"] == 1
    assert integ_adopt.verify_integrity()["overall_status"] == "VERIFIED_ANCHORED_HISTORY"
