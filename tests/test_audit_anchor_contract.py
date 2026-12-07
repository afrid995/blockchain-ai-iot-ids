"""Phase 7E.3 smart contract tests for AuditAnchorRegistry.sol (C01-C30)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from eth_tester.exceptions import TransactionFailed
from web3 import EthereumTesterProvider, Web3
from web3.exceptions import ContractLogicError

REVERT_ERR = (ContractLogicError, TransactionFailed)

from blockchain.scripts.compile import compile_audit_anchor_contract
from core.audit_anchor_client import AuditAnchorClient
from core.audit_integrity import GENESIS_HASH, stream_id_to_bytes32

ZERO_BYTES32 = b"\x00" * 32
HASH_1 = bytes.fromhex("11" * 32)
HASH_2 = bytes.fromhex("22" * 32)
HASH_3 = bytes.fromhex("33" * 32)
HASH_ALT = bytes.fromhex("aa" * 32)
STREAM_A = stream_id_to_bytes32("0123456789abcdef0123456789abcdef")
STREAM_B = stream_id_to_bytes32("fedcba9876543210fedcba9876543210")


def _deploy_fresh_contract():
    provider = EthereumTesterProvider()
    client = AuditAnchorClient(provider=provider)
    meta = client.deploy_contract(deployment_file=None)
    return client, client.w3, client.contract, meta


def test_c01_to_c04_compile_deploy_owner_and_authorization(tmp_path: Path):
    # C01: Successful audit contract compilation
    out_file = compile_audit_anchor_contract(output_dir=tmp_path / "artifacts")
    assert out_file.exists()
    compiled = json.loads(out_file.read_text(encoding="utf-8"))
    assert compiled["contractName"] == "AuditAnchorRegistry"
    assert compiled["solcVersion"] == "0.8.20"
    assert len(compiled["bytecode"]) > 100

    # C02 & C03: Successful independent deployment & correct owner identity
    _, w3, contract, meta = _deploy_fresh_contract()
    assert Web3.is_address(meta["contract_address"])
    assert contract.functions.owner().call() == w3.eth.accounts[0]

    # C04: Unauthorized account submission rejected
    unauthorized = w3.eth.accounts[1]
    with pytest.raises(REVERT_ERR, match="caller is not the authorized owner"):
        contract.functions.submitAnchor(STREAM_A, 1, HASH_1, ZERO_BYTES32, 1).transact(
            {"from": unauthorized}
        )


def test_c05_to_c11_first_anchor_and_input_invariants():
    _, w3, contract, _ = _deploy_fresh_contract()
    owner = w3.eth.accounts[0]

    # C08: Zero stream identity rejected
    with pytest.raises(REVERT_ERR, match="streamId cannot be zero"):
        contract.functions.submitAnchor(ZERO_BYTES32, 1, HASH_1, ZERO_BYTES32, 1).transact({"from": owner})

    # C09: Zero sequence rejected
    with pytest.raises(REVERT_ERR, match="committedSequence must be greater than zero"):
        contract.functions.submitAnchor(STREAM_A, 0, HASH_1, ZERO_BYTES32, 1).transact({"from": owner})

    # C10: Zero chain-head hash rejected
    with pytest.raises(REVERT_ERR, match="chainHeadHash cannot be zero"):
        contract.functions.submitAnchor(STREAM_A, 1, ZERO_BYTES32, ZERO_BYTES32, 1).transact({"from": owner})

    # C11: Unsupported schema version rejected
    with pytest.raises(REVERT_ERR, match="unsupported schemaVersion"):
        contract.functions.submitAnchor(STREAM_A, 1, HASH_1, ZERO_BYTES32, 2).transact({"from": owner})

    # C07: First anchor requires zero previous anchor
    with pytest.raises(REVERT_ERR, match="first anchor must reference zero genesis anchor"):
        contract.functions.submitAnchor(STREAM_A, 1, HASH_1, HASH_ALT, 1).transact({"from": owner})

    # C05 & C06: Successful first anchor at index 1
    tx = contract.functions.submitAnchor(STREAM_A, 5, HASH_1, ZERO_BYTES32, 1).transact({"from": owner})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    assert receipt["status"] == 1
    assert contract.functions.getAnchorCount(STREAM_A).call() == 1
    assert contract.functions.hasAnchors(STREAM_A).call() is True

    rec1 = contract.functions.getAnchor(STREAM_A, 1).call()
    assert rec1[0] == STREAM_A
    assert rec1[1] == 1  # 1-based anchorIndex
    assert rec1[2] == 5  # committedSequence
    assert rec1[3] == HASH_1
    assert rec1[4] == ZERO_BYTES32
    assert rec1[5] == 1
    assert rec1[6] == owner
    assert rec1[7] > 0


def test_c12_to_c18_subsequent_anchors_and_monotonicity_invariants():
    _, w3, contract, _ = _deploy_fresh_contract()
    owner = w3.eth.accounts[0]

    w3.eth.wait_for_transaction_receipt(
        contract.functions.submitAnchor(STREAM_A, 5, HASH_1, ZERO_BYTES32, 1).transact({"from": owner})
    )

    # C14: Duplicate sequence rejected
    with pytest.raises(REVERT_ERR, match="committedSequence must strictly increase"):
        contract.functions.submitAnchor(STREAM_A, 5, HASH_1, HASH_1, 1).transact({"from": owner})

    # C15: Conflicting hash at existing sequence rejected
    with pytest.raises(REVERT_ERR, match="committedSequence must strictly increase"):
        contract.functions.submitAnchor(STREAM_A, 5, HASH_ALT, HASH_1, 1).transact({"from": owner})

    # C16: Lower sequence rejected
    with pytest.raises(REVERT_ERR, match="committedSequence must strictly increase"):
        contract.functions.submitAnchor(STREAM_A, 3, HASH_2, HASH_1, 1).transact({"from": owner})

    # C17: Incorrect previous anchor reference rejected
    with pytest.raises(REVERT_ERR, match="previousAnchorHash must match previous chainHeadHash"):
        contract.functions.submitAnchor(STREAM_A, 12, HASH_2, HASH_ALT, 1).transact({"from": owner})

    # C18: Schema version mismatch rejected (unsupported or altered)
    with pytest.raises(REVERT_ERR):
        contract.functions.submitAnchor(STREAM_A, 12, HASH_2, HASH_1, 2).transact({"from": owner})

    # Unchanged chainHeadHash at higher sequence rejected
    with pytest.raises(REVERT_ERR, match="chainHeadHash must advance"):
        contract.functions.submitAnchor(STREAM_A, 12, HASH_1, HASH_1, 1).transact({"from": owner})

    # C12 & C13: Successful subsequent anchor at index 2 with strictly increasing sequence
    tx2 = contract.functions.submitAnchor(STREAM_A, 12, HASH_2, HASH_1, 1).transact({"from": owner})
    receipt2 = w3.eth.wait_for_transaction_receipt(tx2)
    assert receipt2["status"] == 1

    # C27: Verify prior rejections left count == 2 and rec1 unchanged
    assert contract.functions.getAnchorCount(STREAM_A).call() == 2
    rec1 = contract.functions.getAnchor(STREAM_A, 1).call()
    rec2 = contract.functions.getAnchor(STREAM_A, 2).call()
    assert rec1[1] == 1 and rec1[2] == 5 and rec1[3] == HASH_1
    assert rec2[1] == 2 and rec2[2] == 12 and rec2[3] == HASH_2 and rec2[4] == HASH_1


def test_c19_to_c30_streams_retrieval_events_immutability_and_interface():
    _, w3, contract, _ = _deploy_fresh_contract()
    owner = w3.eth.accounts[0]
    non_owner = w3.eth.accounts[2]

    # C23: Unknown stream behavior
    assert contract.functions.getAnchorCount(STREAM_B).call() == 0
    assert contract.functions.hasAnchors(STREAM_B).call() is False
    with pytest.raises(REVERT_ERR, match="stream has no anchors"):
        contract.functions.getLatestAnchor(STREAM_B).call()
    with pytest.raises(REVERT_ERR, match="anchorIndex out of range"):
        contract.functions.getAnchor(STREAM_B, 1).call()

    # C24: Invalid anchor index (0 and out of range)
    with pytest.raises(REVERT_ERR, match="anchorIndex must be >= 1"):
        contract.functions.getAnchor(STREAM_A, 0).call()

    # C19: Independent stream histories
    r_a1 = w3.eth.wait_for_transaction_receipt(
        contract.functions.submitAnchor(STREAM_A, 4, HASH_1, ZERO_BYTES32, 1).transact({"from": owner})
    )
    r_b1 = w3.eth.wait_for_transaction_receipt(
        contract.functions.submitAnchor(STREAM_B, 2, HASH_ALT, ZERO_BYTES32, 1).transact({"from": owner})
    )
    r_a2 = w3.eth.wait_for_transaction_receipt(
        contract.functions.submitAnchor(STREAM_A, 9, HASH_2, HASH_1, 1).transact({"from": owner})
    )
    assert r_a1["status"] == 1 and r_b1["status"] == 1 and r_a2["status"] == 1

    # C22: Correct anchor counts
    assert contract.functions.getAnchorCount(STREAM_A).call() == 2
    assert contract.functions.getAnchorCount(STREAM_B).call() == 1

    # C20, C21, C25, C28, C29: Retrieval (including from non-owner), field equality, historical immutability
    hist_a1 = contract.functions.getAnchor(STREAM_A, 1).call({"from": non_owner})
    latest_a = contract.functions.getLatestAnchor(STREAM_A).call({"from": non_owner})
    latest_b = contract.functions.getLatestAnchor(STREAM_B).call({"from": non_owner})
    assert hist_a1[1] == 1 and hist_a1[2] == 4 and hist_a1[3] == HASH_1
    assert latest_a[1] == 2 and latest_a[2] == 9 and latest_a[3] == HASH_2 and latest_a[4] == HASH_1
    assert latest_b[1] == 1 and latest_b[2] == 2 and latest_b[3] == HASH_ALT

    # C26: Emitted event matches stored checkpoint
    ev = contract.events.AnchorSubmitted().process_receipt(r_a2)[0]["args"]
    assert ev["streamId"] == STREAM_A
    assert ev["anchorIndex"] == latest_a[1]
    assert ev["committedSequence"] == latest_a[2]
    assert ev["chainHeadHash"] == latest_a[3]
    assert ev["previousAnchorHash"] == latest_a[4]
    assert ev["schemaVersion"] == latest_a[5]
    assert ev["anchorer"] == latest_a[6]
    assert ev["anchoredAt"] == latest_a[7]

    # C30: No overwrite, deletion, reset, or model governance functions in contract ABI
    fn_names = {item["name"] for item in contract.abi if item.get("type") == "function"}
    assert fn_names == {
        "owner",
        "SUPPORTED_SCHEMA_VERSION",
        "submitAnchor",
        "getAnchor",
        "getLatestAnchor",
        "getAnchorCount",
        "hasAnchors",
    }
