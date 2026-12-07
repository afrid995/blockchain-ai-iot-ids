"""Python Web3 client for the AuditAnchorRegistry smart contract (Phase 7E.3).

Strictly independent from ModelRegistry / BlockchainRegistryClient and never invoked
during steady-state prediction or AuditService.log_event() append operations.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Union

from web3 import EthereumTesterProvider, Web3
from web3.exceptions import ContractLogicError, TimeExhausted, Web3Exception
try:
    from eth_tester.exceptions import TransactionFailed as _EthTesterTransactionFailed
except Exception:  # pragma: no cover
    _EthTesterTransactionFailed = ContractLogicError  # type: ignore[misc,assignment]

_REVERT_EXCEPTIONS = (ContractLogicError, _EthTesterTransactionFailed)

from core.audit_integrity import (
    AUDIT_SCHEMA_VERSION,
    GENESIS_HASH,
    AuditSerializationError,
    stream_id_to_bytes32,
    validate_sha256_hex,
)

DEFAULT_RPC_URL = "http://127.0.0.1:8545"
DEFAULT_AUDIT_ANCHOR_ARTIFACT_PATH = "blockchain/artifacts/AuditAnchorRegistry.json"
DEFAULT_AUDIT_ANCHOR_DEPLOYMENT_PATH = "blockchain/deployment/audit_anchor_deployment.json"
DEPLOYMENT_METADATA_SCHEMA_VERSION = 1
AUDIT_ANCHOR_CONTRACT_VERSION = "1.0.0"


class AuditAnchorError(RuntimeError):
    """Structured client-level error for AuditAnchorRegistry operations."""

    def __init__(
        self,
        error_code: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.error_code = error_code
        self.message = message
        self.details = details or {}
        super().__init__(f"{error_code}: {message}")


def chain_head_hex_to_bytes32(hex_digest: str, *, allow_zero: bool = False) -> bytes:
    """Convert a 64-character SHA-256 hex digest into raw 32 bytes without double-hashing."""
    if not isinstance(hex_digest, str):
        raise AuditAnchorError(
            "INVALID_CHAIN_HEAD_HASH",
            "Chain-head hash must be a 64-character lowercase hexadecimal string.",
        )
    clean = hex_digest.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    try:
        validated = validate_sha256_hex(clean, "chain_head_hash")
    except AuditSerializationError as exc:
        raise AuditAnchorError("INVALID_CHAIN_HEAD_HASH", str(exc)) from exc
    if not allow_zero and validated == GENESIS_HASH:
        raise AuditAnchorError(
            "INVALID_CHAIN_HEAD_HASH",
            "Chain-head hash cannot be all zeros.",
        )
    return bytes.fromhex(validated)


def bytes32_to_hex(value: Union[bytes, bytearray, str]) -> str:
    """Convert raw 32-byte value or hex string into 64-character lowercase hex."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex().lower()
    if isinstance(value, str):
        clean = value.strip().lower()
        return clean[2:] if clean.startswith("0x") else clean
    raise AuditAnchorError("INVALID_CHAIN_HEAD_HASH", f"Unsupported bytes32 value type: {type(value).__name__}")


def _normalize_block_hash(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex().lower()
    if hasattr(value, "hex"):
        h = str(value.hex()).lower()
        return h if h.startswith("0x") else "0x" + h
    s = str(value).lower()
    return s if s.startswith("0x") else "0x" + s


def compute_runtime_bytecode_sha256(w3: Web3, contract_address: str) -> str:
    """Compute SHA-256 digest of deployed runtime bytecode at contract_address."""
    checksummed = Web3.to_checksum_address(contract_address)
    code = bytes(w3.eth.get_code(checksummed))
    if not code:
        raise AuditAnchorError(
            "AUDIT_CONTRACT_NOT_FOUND",
            f"No contract bytecode found at address {checksummed}.",
            details={"contract_address": checksummed},
        )
    return hashlib.sha256(code).hexdigest().lower()


class AuditAnchorClient:
    """Python Web3 client for AuditAnchorRegistry checkpoint submission and verification."""

    def __init__(
        self,
        provider: Optional[Union[Web3.HTTPProvider, EthereumTesterProvider]] = None,
        rpc_url: Optional[str] = None,
        contract_address: Optional[str] = None,
        artifact_path: Union[str, Path] = DEFAULT_AUDIT_ANCHOR_ARTIFACT_PATH,
        deployment_metadata: Optional[Mapping[str, Any]] = None,
        receipt_timeout_seconds: int = 30,
    ) -> None:
        self.artifact_path = Path(artifact_path)
        self.rpc_url = rpc_url or DEFAULT_RPC_URL
        self.receipt_timeout_seconds = receipt_timeout_seconds
        self.deployment_metadata = dict(deployment_metadata) if deployment_metadata is not None else None
        self.w3 = self._init_web3(provider, self.rpc_url)
        self.abi: list[Dict[str, Any]] = []
        self.bytecode: str = ""
        self.solc_version: str = "0.8.20"
        self.contract_address: Optional[str] = (
            contract_address
            or (self.deployment_metadata.get("contract_address") if self.deployment_metadata else None)
        )
        self.contract = None
        self.query_count: int = 0

        self._load_artifact()
        if self.contract_address and self.abi:
            checksummed = Web3.to_checksum_address(self.contract_address)
            self.contract_address = checksummed
            self.contract = self.w3.eth.contract(address=checksummed, abi=self.abi)

    def _init_web3(self, provider: Optional[Any], rpc_url: str) -> Web3:
        if provider is not None:
            return Web3(provider)
        return Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 3}))

    def _load_artifact(self) -> None:
        if not self.artifact_path.exists():
            raise FileNotFoundError(
                f"AuditAnchorRegistry artifact not found at {self.artifact_path.resolve()}. "
                "Run: python -m blockchain.scripts.compile --contract audit_anchor"
            )
        with open(self.artifact_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.abi = data["abi"]
        self.bytecode = data["bytecode"]
        self.solc_version = str(data.get("solcVersion", "0.8.20"))

    def is_connected(self) -> bool:
        try:
            return bool(self.w3.is_connected())
        except Exception:
            return False

    def _require_connection(self) -> None:
        if not self.is_connected():
            raise AuditAnchorError(
                "AUDIT_BLOCKCHAIN_UNAVAILABLE",
                f"Blockchain RPC is unavailable ({type(self.w3.provider).__name__}).",
            )

    def _require_contract(self) -> None:
        self._require_connection()
        if not self.contract or not self.contract_address:
            raise AuditAnchorError(
                "AUDIT_CONTRACT_NOT_FOUND",
                "AuditAnchorRegistry contract address is not configured.",
            )
        try:
            code = bytes(self.w3.eth.get_code(self.contract_address))
        except Web3Exception as exc:
            raise AuditAnchorError(
                "AUDIT_BLOCKCHAIN_UNAVAILABLE",
                f"Failed to query contract code: {exc}",
            ) from exc
        if not code:
            raise AuditAnchorError(
                "AUDIT_CONTRACT_NOT_FOUND",
                f"No deployed bytecode at AuditAnchorRegistry address {self.contract_address}.",
                details={"contract_address": self.contract_address},
            )

    def _stream_key(self, stream_id: str) -> bytes:
        try:
            return stream_id_to_bytes32(stream_id)
        except AuditSerializationError as exc:
            raise AuditAnchorError("INVALID_STREAM_ID", str(exc)) from exc

    def _decode_anchor_record(self, raw: tuple[Any, ...], stream_id: Optional[str] = None) -> Dict[str, Any]:
        return {
            "stream_id": stream_id,
            "stream_id_bytes32": bytes32_to_hex(raw[0]),
            "anchor_index": int(raw[1]),
            "committed_sequence": int(raw[2]),
            "chain_head_hash": bytes32_to_hex(raw[3]),
            "previous_anchor_hash": bytes32_to_hex(raw[4]),
            "schema_version": int(raw[5]),
            "anchorer": Web3.to_checksum_address(raw[6]),
            "anchored_at": int(raw[7]),
        }

    def collect_live_context(self) -> Dict[str, Any]:
        """Inspect live chain and contract identity metadata from the connected EVM node."""
        self._require_contract()
        assert self.contract is not None and self.contract_address is not None
        genesis = self.w3.eth.get_block(0)
        owner = self.contract.functions.owner().call()
        self.query_count += 1
        return {
            "contract_name": "AuditAnchorRegistry",
            "contract_version": AUDIT_ANCHOR_CONTRACT_VERSION,
            "solc_version": self.solc_version,
            "rpc_context": (
                type(self.w3.provider).__name__
                if isinstance(self.w3.provider, EthereumTesterProvider)
                else self.rpc_url
            ),
            "chain_id": int(self.w3.eth.chain_id),
            "genesis_block_hash": _normalize_block_hash(genesis["hash"]),
            "contract_address": self.contract_address,
            "runtime_bytecode_sha256": compute_runtime_bytecode_sha256(self.w3, self.contract_address),
            "owner_address": Web3.to_checksum_address(owner),
        }

    def validate_deployment_context(
        self,
        expected_metadata: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Validate live deployment context against expected deployment metadata."""
        live = self.collect_live_context()
        expected = expected_metadata if expected_metadata is not None else self.deployment_metadata
        if expected is None:
            return live

        mismatches: Dict[str, Any] = {}
        exp_addr = expected.get("contract_address")
        if exp_addr and exp_addr.lower() != live["contract_address"].lower():
            mismatches["contract_address"] = {"expected": exp_addr, "actual": live["contract_address"]}
        for field in ("chain_id", "genesis_block_hash", "runtime_bytecode_sha256", "owner_address"):
            exp_val = expected.get(field)
            if exp_val is not None:
                if isinstance(exp_val, str) and exp_val.lower() != str(live[field]).lower():
                    mismatches[field] = {"expected": exp_val, "actual": live[field]}
                elif not isinstance(exp_val, str) and exp_val != live[field]:
                    mismatches[field] = {"expected": exp_val, "actual": live[field]}

        if mismatches:
            raise AuditAnchorError(
                "AUDIT_DEPLOYMENT_MISMATCH",
                "Live blockchain context does not match expected AuditAnchorRegistry deployment metadata.",
                details={"mismatches": mismatches},
            )

        # Independently verify deployment tx/block identity when present in expected metadata
        exp_tx = expected.get("deployment_tx_hash")
        exp_blk_num = expected.get("deployment_block_number")
        exp_blk_hash = expected.get("deployment_block_hash")
        if exp_tx:
            try:
                dep_receipt = self.w3.eth.get_transaction_receipt(exp_tx)
            except Exception:
                dep_receipt = None
            if dep_receipt is None:
                mismatches["deployment_tx_hash"] = {"expected": exp_tx, "actual": None}
            else:
                if int(dep_receipt.get("status", 0)) != 1:
                    mismatches["deployment_tx_status"] = {"expected": 1, "actual": dep_receipt.get("status")}
                rcpt_addr = dep_receipt.get("contractAddress")
                if not rcpt_addr or rcpt_addr.lower() != live["contract_address"].lower():
                    mismatches["deployment_tx_contract"] = {
                        "expected": live["contract_address"],
                        "actual": rcpt_addr,
                    }
                if exp_blk_num is not None and int(dep_receipt["blockNumber"]) != int(exp_blk_num):
                    mismatches["deployment_block_number"] = {
                        "expected": exp_blk_num,
                        "actual": int(dep_receipt["blockNumber"]),
                    }
        if exp_blk_num is not None and exp_blk_hash:
            try:
                blk = self.w3.eth.get_block(int(exp_blk_num))
                actual_blk_hash = _normalize_block_hash(blk["hash"])
            except Exception:
                actual_blk_hash = None
            if not actual_blk_hash or actual_blk_hash.lower() != str(exp_blk_hash).lower():
                mismatches["deployment_block_hash"] = {
                    "expected": exp_blk_hash,
                    "actual": actual_blk_hash,
                }
        if mismatches:
            raise AuditAnchorError(
                "AUDIT_DEPLOYMENT_MISMATCH",
                "Deployment transaction or block identity does not match expected AuditAnchorRegistry metadata.",
                details={"mismatches": mismatches},
            )
        return live

    def deploy_contract(
        self,
        deployment_file: Optional[Union[str, Path]] = None,
        deployer_address: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Deploy AuditAnchorRegistry to the connected EVM and optionally write deployment metadata."""
        self._require_connection()
        deployer = Web3.to_checksum_address(deployer_address or self.w3.eth.accounts[0])
        factory = self.w3.eth.contract(abi=self.abi, bytecode=self.bytecode)
        tx_hash = factory.constructor().transact({"from": deployer})
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=self.receipt_timeout_seconds)
        if receipt["status"] != 1:
            raise AuditAnchorError(
                "ANCHOR_RECEIPT_FAILED",
                "AuditAnchorRegistry deployment transaction failed.",
                details={"tx_hash": _normalize_block_hash(tx_hash)},
            )

        contract_address = Web3.to_checksum_address(receipt["contractAddress"])
        self.contract_address = contract_address
        self.contract = self.w3.eth.contract(address=contract_address, abi=self.abi)

        block = self.w3.eth.get_block(receipt["blockNumber"])
        genesis = self.w3.eth.get_block(0)
        metadata: Dict[str, Any] = {
            "metadata_schema_version": DEPLOYMENT_METADATA_SCHEMA_VERSION,
            "contract_name": "AuditAnchorRegistry",
            "contract_version": AUDIT_ANCHOR_CONTRACT_VERSION,
            "solc_version": self.solc_version,
            "rpc_context": (
                "EthereumTesterProvider"
                if isinstance(self.w3.provider, EthereumTesterProvider)
                else self.rpc_url
            ),
            "chain_id": int(self.w3.eth.chain_id),
            "genesis_block_hash": _normalize_block_hash(genesis["hash"]),
            "contract_address": contract_address,
            "deployment_tx_hash": _normalize_block_hash(tx_hash),
            "deployment_block_number": int(receipt["blockNumber"]),
            "deployment_block_hash": _normalize_block_hash(block["hash"]),
            "gas_used": int(receipt["gasUsed"]),
            "runtime_bytecode_sha256": compute_runtime_bytecode_sha256(self.w3, contract_address),
            "owner_address": deployer,
            "deployed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        self.deployment_metadata = metadata

        if deployment_file is not None:
            dep_path = Path(deployment_file)
            dep_path.parent.mkdir(parents=True, exist_ok=True)
            with open(dep_path, "w", encoding="utf-8") as f:
                json.dump(metadata, f, indent=2)

        return metadata

    def get_owner(self) -> str:
        self._require_contract()
        assert self.contract is not None
        self.query_count += 1
        return Web3.to_checksum_address(self.contract.functions.owner().call())

    def get_anchor_count(self, stream_id: str) -> int:
        self._require_contract()
        assert self.contract is not None
        key = self._stream_key(stream_id)
        self.query_count += 1
        return int(self.contract.functions.getAnchorCount(key).call())

    def has_anchors(self, stream_id: str) -> bool:
        self._require_contract()
        assert self.contract is not None
        key = self._stream_key(stream_id)
        self.query_count += 1
        return bool(self.contract.functions.hasAnchors(key).call())

    def get_anchor(self, stream_id: str, anchor_index: int) -> Dict[str, Any]:
        if isinstance(anchor_index, bool) or not isinstance(anchor_index, int) or anchor_index < 1:
            raise AuditAnchorError("ANCHOR_NOT_FOUND", f"Invalid 1-based anchor_index: {anchor_index!r}")
        self._require_contract()
        assert self.contract is not None
        key = self._stream_key(stream_id)
        self.query_count += 1
        try:
            raw = self.contract.functions.getAnchor(key, anchor_index).call()
        except _REVERT_EXCEPTIONS as exc:
            raise AuditAnchorError("ANCHOR_NOT_FOUND", str(exc)) from exc
        return self._decode_anchor_record(raw, stream_id=stream_id)

    def get_latest_anchor(self, stream_id: str) -> Dict[str, Any]:
        self._require_contract()
        assert self.contract is not None
        key = self._stream_key(stream_id)
        self.query_count += 1
        try:
            raw = self.contract.functions.getLatestAnchor(key).call()
        except _REVERT_EXCEPTIONS as exc:
            raise AuditAnchorError("ANCHOR_NOT_FOUND", str(exc)) from exc
        return self._decode_anchor_record(raw, stream_id=stream_id)

    def get_transaction_status(self, tx_hash: str) -> Dict[str, Any]:
        """Inspect transaction receipt/pending status on-chain for Phase 7E.4 reconciliation."""
        self._require_connection()
        try:
            receipt = self.w3.eth.get_transaction_receipt(tx_hash)
        except Exception:
            receipt = None
        if receipt is not None:
            blk_num = int(receipt["blockNumber"])
            try:
                blk_hash = _normalize_block_hash(self.w3.eth.get_block(blk_num)["hash"])
            except Exception:
                blk_hash = None
            return {
                "state": "CONFIRMED" if int(receipt["status"]) == 1 else "FAILED",
                "receipt": receipt,
                "block_number": blk_num,
                "block_hash": blk_hash,
                "gas_used": int(receipt.get("gasUsed", 0)),
            }
        try:
            tx = self.w3.eth.get_transaction(tx_hash)
            if tx is not None:
                return {"state": "PENDING", "receipt": None, "block_number": None, "block_hash": None}
        except Exception:
            pass
        return {"state": "NOT_FOUND", "receipt": None, "block_number": None, "block_hash": None}

    def submit_anchor_tx(
        self,
        stream_id: str,
        committed_sequence: int,
        chain_head_hash: str,
        previous_anchor_hash: str = GENESIS_HASH,
        schema_version: int = AUDIT_SCHEMA_VERSION,
        sender_address: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Validate inputs/context and submit submitAnchor transaction, returning tx_hash immediately."""
        stream_key = self._stream_key(stream_id)
        if isinstance(committed_sequence, bool) or not isinstance(committed_sequence, int) or committed_sequence < 1:
            raise AuditAnchorError(
                "INVALID_ANCHOR_SEQUENCE",
                f"committed_sequence must be a positive integer, got {committed_sequence!r}.",
            )
        if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version < 1:
            raise AuditAnchorError(
                "INVALID_ANCHOR_SEQUENCE",
                f"schema_version must be a positive integer, got {schema_version!r}.",
            )

        head_bytes32 = chain_head_hex_to_bytes32(chain_head_hash, allow_zero=False)
        prev_bytes32 = chain_head_hex_to_bytes32(previous_anchor_hash, allow_zero=True)
        norm_head_hex = head_bytes32.hex().lower()
        norm_prev_hex = prev_bytes32.hex().lower()

        self._require_contract()
        if self.deployment_metadata is not None:
            self.validate_deployment_context(self.deployment_metadata)
        assert self.contract is not None

        sender = Web3.to_checksum_address(sender_address or self.w3.eth.accounts[0])
        try:
            tx_hash = self.contract.functions.submitAnchor(
                stream_key,
                committed_sequence,
                head_bytes32,
                prev_bytes32,
                schema_version,
            ).transact({"from": sender})
        except _REVERT_EXCEPTIONS as exc:
            raise AuditAnchorError("ANCHOR_TRANSACTION_REVERTED", str(exc)) from exc
        except Web3Exception as exc:
            raise AuditAnchorError("AUDIT_BLOCKCHAIN_UNAVAILABLE", f"Transaction submission failed: {exc}") from exc

        return {
            "tx_hash": _normalize_block_hash(tx_hash),
            "stream_id": stream_id,
            "stream_id_bytes32": stream_key.hex().lower(),
            "committed_sequence": committed_sequence,
            "chain_head_hash": norm_head_hex,
            "previous_anchor_hash": norm_prev_hex,
            "schema_version": schema_version,
            "sender": sender,
        }

    def confirm_anchor_tx(
        self,
        tx_hash: str,
        stream_id: str,
        committed_sequence: int,
        chain_head_hash: str,
        previous_anchor_hash: str = GENESIS_HASH,
        schema_version: int = AUDIT_SCHEMA_VERSION,
        sender_address: Optional[str] = None,
        wait_timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Wait for tx receipt, validate AnchorSubmitted event, and read back stored checkpoint."""
        stream_key = self._stream_key(stream_id)
        norm_head_hex = chain_head_hex_to_bytes32(chain_head_hash, allow_zero=False).hex().lower()
        norm_prev_hex = chain_head_hex_to_bytes32(previous_anchor_hash, allow_zero=True).hex().lower()
        self._require_contract()
        assert self.contract is not None and self.contract_address is not None

        sender = Web3.to_checksum_address(sender_address or self.w3.eth.accounts[0])
        timeout = wait_timeout_seconds if wait_timeout_seconds is not None else self.receipt_timeout_seconds
        tx_hash_hex = _normalize_block_hash(tx_hash)

        try:
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash_hex, timeout=timeout)
        except (TimeExhausted, TimeoutError) as exc:
            raise AuditAnchorError(
                "ANCHOR_RECEIPT_TIMEOUT",
                f"Timed out waiting for receipt for tx {tx_hash_hex}; status is pending/unknown.",
                details={"tx_hash": tx_hash_hex, "stream_id": stream_id, "committed_sequence": committed_sequence},
            ) from exc
        except Web3Exception as exc:
            raise AuditAnchorError(
                "AUDIT_BLOCKCHAIN_UNAVAILABLE",
                f"Receipt retrieval failed for tx {tx_hash_hex}: {exc}",
                details={"tx_hash": tx_hash_hex},
            ) from exc

        block_num = int(receipt["blockNumber"])
        if int(receipt["status"]) != 1:
            raise AuditAnchorError(
                "ANCHOR_RECEIPT_FAILED",
                f"Transaction {tx_hash_hex} failed on-chain (status={receipt['status']}).",
                details={"tx_hash": tx_hash_hex, "block_number": block_num},
            )

        events = self.contract.events.AnchorSubmitted().process_receipt(receipt)
        if not events:
            raise AuditAnchorError(
                "ANCHOR_READBACK_MISMATCH",
                f"Confirmed tx {tx_hash_hex} did not emit AnchorSubmitted.",
                details={"tx_hash": tx_hash_hex},
            )
        ev = events[0]
        if str(ev.get("address", "")).lower() != self.contract_address.lower():
            raise AuditAnchorError(
                "ANCHOR_READBACK_MISMATCH",
                "AnchorSubmitted event emitted by unexpected contract address.",
                details={"tx_hash": tx_hash_hex, "emitter": ev.get("address"), "expected": self.contract_address},
            )
        ev_args = ev["args"]
        anchor_index = int(ev_args["anchorIndex"])

        readback = self.get_anchor(stream_id, anchor_index)
        if (
            readback["stream_id_bytes32"] != stream_key.hex().lower()
            or readback["anchor_index"] != anchor_index
            or readback["committed_sequence"] != committed_sequence
            or readback["chain_head_hash"] != norm_head_hex
            or readback["previous_anchor_hash"] != norm_prev_hex
            or readback["schema_version"] != schema_version
            or readback["anchorer"].lower() != sender.lower()
            or bytes32_to_hex(ev_args["streamId"]) != stream_key.hex().lower()
            or bytes32_to_hex(ev_args["chainHeadHash"]) != norm_head_hex
            or bytes32_to_hex(ev_args["previousAnchorHash"]) != norm_prev_hex
            or int(ev_args["committedSequence"]) != committed_sequence
            or int(ev_args["schemaVersion"]) != schema_version
            or str(ev_args["anchorer"]).lower() != sender.lower()
            or int(ev_args["anchoredAt"]) != readback["anchored_at"]
        ):
            raise AuditAnchorError(
                "ANCHOR_READBACK_MISMATCH",
                "On-chain checkpoint read-back or event payload did not match submitted values.",
                details={"tx_hash": tx_hash_hex, "anchor_index": anchor_index, "readback": readback},
            )

        try:
            block_hash = _normalize_block_hash(self.w3.eth.get_block(block_num)["hash"])
        except Exception:
            block_hash = None

        return {
            "confirmed": True,
            "tx_hash": tx_hash_hex,
            "block_number": block_num,
            "block_hash": block_hash,
            "gas_used": int(receipt["gasUsed"]),
            "anchor_index": anchor_index,
            "stream_id": stream_id,
            "stream_id_bytes32": stream_key.hex().lower(),
            "committed_sequence": committed_sequence,
            "chain_head_hash": norm_head_hex,
            "previous_anchor_hash": norm_prev_hex,
            "schema_version": schema_version,
            "anchorer": readback["anchorer"],
            "anchored_at": readback["anchored_at"],
            "readback": readback,
        }

    def submit_anchor(
        self,
        stream_id: str,
        committed_sequence: int,
        chain_head_hash: str,
        previous_anchor_hash: str = GENESIS_HASH,
        schema_version: int = AUDIT_SCHEMA_VERSION,
        sender_address: Optional[str] = None,
        wait_timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Submit a checkpoint, verify receipt, validate AnchorSubmitted event, and read back."""
        submitted = self.submit_anchor_tx(
            stream_id=stream_id,
            committed_sequence=committed_sequence,
            chain_head_hash=chain_head_hash,
            previous_anchor_hash=previous_anchor_hash,
            schema_version=schema_version,
            sender_address=sender_address,
        )
        return self.confirm_anchor_tx(
            tx_hash=submitted["tx_hash"],
            stream_id=stream_id,
            committed_sequence=committed_sequence,
            chain_head_hash=chain_head_hash,
            previous_anchor_hash=previous_anchor_hash,
            schema_version=schema_version,
            sender_address=submitted["sender"],
            wait_timeout_seconds=wait_timeout_seconds,
        )
