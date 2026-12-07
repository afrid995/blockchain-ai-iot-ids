"""Phase 7E.3 Python AuditAnchorClient tests (B01-B23), E2E SQLite->contract test, and gas benchmarks."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from web3 import EthereumTesterProvider
from web3.exceptions import TimeExhausted

from backend.config import settings
from backend.services.audit_service import AuditService
from blockchain.scripts.deploy_audit_anchor import deploy_audit_anchor
from core.audit_anchor_client import (
    AuditAnchorClient,
    AuditAnchorError,
    chain_head_hex_to_bytes32,
)
from core.audit_integrity import GENESIS_HASH, stream_id_to_bytes32
from core.blockchain import BlockchainRegistryClient
from core.hashing import calculate_sha256

FIXED_STREAM_ID = "0123456789abcdef0123456789abcdef"
FIXED_STREAM_BYTES32_HEX = "3eb1bd439947eb762998e566ccc2e099c791118b2f40579cc4f7da2b5061b7f9"
FIXED_ENTRY_HASH = "0a61ee964953b3d8a7253119c2a11eff2f3a024c9666a3ad88bf2d8db6743cf3"
HASH_2 = "22" * 32
HASH_3 = "33" * 32


def test_b01_to_b04_conversions_and_input_validation():
    # B01: Correct stream_id_to_bytes32 conversion (fixed vector)
    assert stream_id_to_bytes32(FIXED_STREAM_ID).hex() == FIXED_STREAM_BYTES32_HEX

    # B02: Correct chain-head hash bytes32 conversion without double-hashing
    assert chain_head_hex_to_bytes32(FIXED_ENTRY_HASH).hex() == FIXED_ENTRY_HASH

    # B03: Invalid stream identity rejection
    client = AuditAnchorClient(provider=EthereumTesterProvider())
    client.deploy_contract()
    with pytest.raises(AuditAnchorError) as exc_sid:
        client.get_anchor_count("   ")
    assert exc_sid.value.error_code == "INVALID_STREAM_ID"

    # B04: Invalid hash representation rejection (short, non-hex, all-zero head)
    with pytest.raises(AuditAnchorError) as exc_short:
        chain_head_hex_to_bytes32("abcd")
    assert exc_short.value.error_code == "INVALID_CHAIN_HEAD_HASH"

    with pytest.raises(AuditAnchorError) as exc_zero:
        chain_head_hex_to_bytes32(GENESIS_HASH)
    assert exc_zero.value.error_code == "INVALID_CHAIN_HEAD_HASH"


def test_b05_to_b13_submission_readback_retrieval_and_reverts():
    provider = EthereumTesterProvider()
    client = AuditAnchorClient(provider=provider)
    client.deploy_contract()

    # B11: Empty-stream behavior
    assert client.has_anchors(FIXED_STREAM_ID) is False
    assert client.get_anchor_count(FIXED_STREAM_ID) == 0
    with pytest.raises(AuditAnchorError) as exc_empty:
        client.get_latest_anchor(FIXED_STREAM_ID)
    assert exc_empty.value.error_code == "ANCHOR_NOT_FOUND"

    # B05, B06, B07, B08: Submission, receipt validation, AnchorSubmitted event, read-back validation
    res1 = client.submit_anchor(
        stream_id=FIXED_STREAM_ID,
        committed_sequence=4,
        chain_head_hash=FIXED_ENTRY_HASH,
        previous_anchor_hash=GENESIS_HASH,
    )
    assert res1["confirmed"] is True
    assert res1["anchor_index"] == 1
    assert res1["committed_sequence"] == 4
    assert res1["chain_head_hash"] == FIXED_ENTRY_HASH
    assert res1["gas_used"] > 0

    res2 = client.submit_anchor(
        stream_id=FIXED_STREAM_ID,
        committed_sequence=10,
        chain_head_hash=HASH_2,
        previous_anchor_hash=FIXED_ENTRY_HASH,
    )
    assert res2["anchor_index"] == 2

    # B09 & B10: Latest & historical checkpoint retrieval
    latest = client.get_latest_anchor(FIXED_STREAM_ID)
    hist1 = client.get_anchor(FIXED_STREAM_ID, 1)
    assert latest["anchor_index"] == 2 and latest["chain_head_hash"] == HASH_2
    assert hist1["anchor_index"] == 1 and hist1["chain_head_hash"] == FIXED_ENTRY_HASH

    # B12: Contract revert handling (duplicate sequence)
    with pytest.raises(AuditAnchorError) as exc_rev:
        client.submit_anchor(
            stream_id=FIXED_STREAM_ID,
            committed_sequence=10,
            chain_head_hash=HASH_3,
            previous_anchor_hash=HASH_2,
        )
    assert exc_rev.value.error_code == "ANCHOR_TRANSACTION_REVERTED"

    # B13: Unauthorized sender handling
    non_owner = client.w3.eth.accounts[1]
    with pytest.raises(AuditAnchorError) as exc_unauth:
        client.submit_anchor(
            stream_id=FIXED_STREAM_ID,
            committed_sequence=12,
            chain_head_hash=HASH_3,
            previous_anchor_hash=HASH_2,
            sender_address=non_owner,
        )
    assert exc_unauth.value.error_code == "ANCHOR_TRANSACTION_REVERTED"


def test_b14_to_b19_failure_modes_and_context_validation(tmp_path: Path):
    # B14: Blockchain unavailable handling (unreachable RPC)
    unavail = AuditAnchorClient(rpc_url="http://127.0.0.1:65432", contract_address="0x" + "11" * 20)
    with pytest.raises(AuditAnchorError) as exc_unavail:
        unavail.get_anchor_count(FIXED_STREAM_ID)
    assert exc_unavail.value.error_code == "AUDIT_BLOCKCHAIN_UNAVAILABLE"

    # B15: Missing contract code handling (EOA address on live EVM)
    provider = EthereumTesterProvider()
    eoa_client = AuditAnchorClient(provider=provider, contract_address=None)
    eoa_addr = eoa_client.w3.eth.accounts[3]
    missing_code = AuditAnchorClient(provider=provider, contract_address=eoa_addr)
    with pytest.raises(AuditAnchorError) as exc_nocode:
        missing_code.get_anchor_count(FIXED_STREAM_ID)
    assert exc_nocode.value.error_code == "AUDIT_CONTRACT_NOT_FOUND"

    # B16: Deployment identity mismatch handling & safe deploy_audit_anchor refusal
    dep_file = tmp_path / "audit_anchor_deployment.json"
    deployed = deploy_audit_anchor(deployment_output=dep_file, provider=provider)
    assert deployed["deployment_action"] == "DEPLOYED_NEW"

    bad_meta = json.loads(dep_file.read_text(encoding="utf-8"))
    bad_meta["chain_id"] = 999999
    dep_file.write_text(json.dumps(bad_meta), encoding="utf-8")
    with pytest.raises(AuditAnchorError) as exc_mismatch:
        deploy_audit_anchor(deployment_output=dep_file, provider=provider, force_redeploy=False)
    assert exc_mismatch.value.error_code == "AUDIT_DEPLOYMENT_MISMATCH"

    # Explicit --force-redeploy preserves prior metadata backup and discloses context change
    redeployed = deploy_audit_anchor(deployment_output=dep_file, provider=provider, force_redeploy=True)
    assert redeployed["deployment_action"] == "REDEPLOYED_FORCED"
    assert Path(redeployed["previous_deployment_backup"]).exists()
    assert "continuity_disclosure" in redeployed

    # B17: Transaction receipt timeout handling (targeted mock on wait_for_transaction_receipt)
    real_client = AuditAnchorClient(provider=provider)
    real_client.deploy_contract()
    with patch.object(real_client.w3.eth, "wait_for_transaction_receipt", side_effect=TimeExhausted("timeout")):
        with pytest.raises(AuditAnchorError) as exc_to:
            real_client.submit_anchor(FIXED_STREAM_ID, 1, FIXED_ENTRY_HASH, GENESIS_HASH)
    assert exc_to.value.error_code == "ANCHOR_RECEIPT_TIMEOUT"
    assert "tx_hash" in exc_to.value.details

    # B18: Receipt status=0 failure handling (targeted mock on fresh contract)
    fail_client = AuditAnchorClient(provider=EthereumTesterProvider())
    fail_client.deploy_contract()
    with patch.object(
        fail_client.w3.eth,
        "wait_for_transaction_receipt",
        return_value={"status": 0, "blockNumber": 1, "gasUsed": 21000},
    ):
        with pytest.raises(AuditAnchorError) as exc_fail:
            fail_client.submit_anchor(FIXED_STREAM_ID, 1, FIXED_ENTRY_HASH, GENESIS_HASH)
    assert exc_fail.value.error_code == "ANCHOR_RECEIPT_FAILED"

    # B19: Read-back mismatch handling (targeted mock on get_anchor)
    real_client2 = AuditAnchorClient(provider=EthereumTesterProvider())
    real_client2.deploy_contract()
    with patch.object(
        real_client2,
        "get_anchor",
        return_value={
            "stream_id_bytes32": FIXED_STREAM_BYTES32_HEX,
            "anchor_index": 1,
            "committed_sequence": 999,
            "chain_head_hash": FIXED_ENTRY_HASH,
            "previous_anchor_hash": GENESIS_HASH,
            "schema_version": 1,
            "anchorer": real_client2.w3.eth.accounts[0],
            "anchored_at": 1,
        },
    ):
        with pytest.raises(AuditAnchorError) as exc_rb:
            real_client2.submit_anchor(FIXED_STREAM_ID, 1, FIXED_ENTRY_HASH, GENESIS_HASH)
    assert exc_rb.value.error_code == "ANCHOR_READBACK_MISMATCH"

    # Missing AnchorSubmitted event handling (receipt status=1 with empty logs)
    real_client3 = AuditAnchorClient(provider=EthereumTesterProvider())
    real_client3.deploy_contract()
    with patch.object(
        real_client3.w3.eth,
        "wait_for_transaction_receipt",
        return_value={"status": 1, "blockNumber": 1, "gasUsed": 1000, "logs": []},
    ):
        with pytest.raises(AuditAnchorError) as exc_noev:
            real_client3.submit_anchor(FIXED_STREAM_ID, 1, FIXED_ENTRY_HASH, GENESIS_HASH)
    assert exc_noev.value.error_code == "ANCHOR_READBACK_MISMATCH"


def test_b20_to_b23_isolation_from_model_registry_and_audit_appends(tmp_path: Path):
    # B20 & B21: Separate configuration and no interference with ModelRegistry
    assert settings.DEPLOYMENT_INFO_PATH != settings.AUDIT_ANCHOR_DEPLOYMENT_PATH
    assert settings.CONTRACT_ARTIFACT_PATH != settings.AUDIT_ANCHOR_ARTIFACT_PATH

    provider = EthereumTesterProvider()
    model_client = BlockchainRegistryClient(provider=provider)
    model_client.deploy_contract(deployment_file=None)
    s1_sha = calculate_sha256(settings.MODEL_PATH)
    model_client.register_model(settings.MODEL_ID, settings.MODEL_VERSION, s1_sha, settings.ALGORITHM)

    anchor_client = AuditAnchorClient(provider=provider)
    anchor_client.deploy_contract(deployment_file=None)
    assert anchor_client.contract_address != model_client.contract_address
    assert model_client.verify_model_against_blockchain(settings.MODEL_PATH, settings.MODEL_ID, settings.MODEL_VERSION)["verified"] is True

    # B22 & B23: AuditService.log_event() makes 0 blockchain calls
    q_before = anchor_client.query_count
    svc = AuditService(db_path=tmp_path / "isolated_b22.db")
    svc.log_event("PREDICTION", "SUCCESS", model_id=settings.MODEL_ID, prediction="Normal")
    assert anchor_client.query_count == q_before


def test_end_to_end_local_sqlite_chain_to_contract_and_gas_measurements(tmp_path: Path):
    """Section 21 & 23: Local isolated SQLite chain -> AuditAnchorRegistry checkpoints + gas."""
    db_path = tmp_path / "e2e_anchor.db"
    svc = AuditService(db_path=db_path)  # seq 1: AUDIT_MIGRATION_BASELINE
    svc.log_event("MODEL_VERIFICATION", "SUCCESS", model_id=settings.MODEL_ID, verification_status="VERIFIED")
    svc.log_event("MODEL_LOAD", "SUCCESS", model_id=settings.MODEL_ID, verification_status="VERIFIED")
    svc.log_event("PREDICTION", "SUCCESS", model_id=settings.MODEL_ID, prediction="Normal")

    local_verify = svc.verify_local_integrity()
    assert local_verify["status"] == "LOCAL_CHAIN_VALID"
    meta = svc.get_stream_metadata()
    stream_id = meta["stream_id"]
    head_seq_1 = meta["chain_head_sequence"]
    head_hash_1 = meta["chain_head_hash"]
    assert head_seq_1 == 4

    provider = EthereumTesterProvider()
    client = AuditAnchorClient(provider=provider)
    dep_meta = client.deploy_contract(deployment_file=tmp_path / "e2e_dep.json")
    assert dep_meta["gas_used"] > 0

    cp1 = client.submit_anchor(
        stream_id=stream_id,
        committed_sequence=head_seq_1,
        chain_head_hash=head_hash_1,
        previous_anchor_hash=GENESIS_HASH,
    )
    rb1 = client.get_anchor(stream_id, 1)
    assert rb1["stream_id_bytes32"] == stream_id_to_bytes32(stream_id).hex()
    assert rb1["committed_sequence"] == head_seq_1
    assert rb1["chain_head_hash"] == head_hash_1
    assert rb1["previous_anchor_hash"] == GENESIS_HASH
    assert rb1["schema_version"] == 1
    assert cp1["gas_used"] > 0

    # Append more isolated events and anchor second checkpoint
    svc.log_event("PREDICTION", "SUCCESS", model_id=settings.MODEL_ID, prediction="Attack")
    svc.log_event("ADVISORY_RECOMMENDATION", "SUCCESS", model_id=settings.MODEL_ID)
    meta2 = svc.get_stream_metadata()
    head_seq_2 = meta2["chain_head_sequence"]
    head_hash_2 = meta2["chain_head_hash"]
    assert head_seq_2 == 6

    cp2 = client.submit_anchor(
        stream_id=stream_id,
        committed_sequence=head_seq_2,
        chain_head_hash=head_hash_2,
        previous_anchor_hash=head_hash_1,
    )
    assert cp2["anchor_index"] == 2
    assert client.get_anchor_count(stream_id) == 2
    assert client.get_anchor(stream_id, 1)["chain_head_hash"] == head_hash_1
    assert client.get_anchor(stream_id, 2)["chain_head_hash"] == head_hash_2
    assert client.get_anchor(stream_id, 2)["previous_anchor_hash"] == head_hash_1
