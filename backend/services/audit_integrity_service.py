"""Independent Audit Integrity Verification & Manual Anchoring Service (Phase 7E.4).

Coordinates:
- Independent external trust reference (`audit_trust_context.json` outside audit.db)
- Consistent local SQLite verification snapshots (`AuditService.get_integrity_verification_snapshot()`)
- Anchor lifecycle persistence (`audit_anchors` table) & R01-R12 reconciliation
- Manual-only checkpoint submission via `AuditAnchorClient` (0 per-flow RPC calls)
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from core.audit_anchor_client import AuditAnchorClient, AuditAnchorError
from core.audit_integrity import AUDIT_SCHEMA_VERSION, GENESIS_HASH, stream_id_to_bytes32
from backend.services.audit_service import AuditService

TRUST_REFERENCE_SCHEMA_VERSION = 1


class AuditIntegrityOperationError(RuntimeError):
    """Structured error for integrity verification, trust context, and manual anchoring."""

    def __init__(
        self,
        error_code: str,
        message: str,
        http_status: int = 409,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.error_code = error_code
        self.message = message
        self.http_status = http_status
        self.details = details or {}
        super().__init__(f"{error_code}: {message}")


def _compute_deployment_context_id(dep: Mapping[str, Any]) -> str:
    payload = "|".join([
        str(dep.get("contract_address", "")).lower(),
        str(dep.get("chain_id", "")),
        str(dep.get("genesis_block_hash", "")).lower(),
        str(dep.get("runtime_bytecode_sha256", "")).lower(),
        str(dep.get("owner_address", "")).lower(),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest().lower()


class TrustReferenceManager:
    """Manages atomic persistence and validation of the independent external trust reference."""

    def __init__(self, trust_context_path: Path) -> None:
        self.path = Path(trust_context_path)
        self._io_lock = threading.RLock()

    def exists(self) -> bool:
        return self.path.exists()

    def load(self) -> Dict[str, Any]:
        with self._io_lock:
            if not self.path.exists():
                raise AuditIntegrityOperationError(
                    "TRUST_NOT_INITIALIZED",
                    "Independent audit trust reference is not initialized.",
                    http_status=409,
                    details={"trust_context_path": str(self.path)},
                )
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise AuditIntegrityOperationError(
                    "TRUST_CONTEXT_CORRUPTED",
                    f"Independent audit trust reference is unreadable or corrupted: {exc}",
                    http_status=409,
                ) from exc

            if not isinstance(data, dict) or data.get("trust_schema_version") != TRUST_REFERENCE_SCHEMA_VERSION:
                raise AuditIntegrityOperationError(
                    "TRUST_CONTEXT_CORRUPTED",
                    "Invalid or unsupported trust_schema_version in independent trust reference.",
                    http_status=409,
                )
            for req in ("expected_stream_id", "expected_stream_key", "deployment_context"):
                if not data.get(req):
                    raise AuditIntegrityOperationError(
                        "TRUST_CONTEXT_CORRUPTED",
                        f"Missing required field '{req}' in independent trust reference.",
                        http_status=409,
                    )
            return data

    def save_atomic(self, data: Dict[str, Any]) -> None:
        with self._io_lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.path.with_name(f"{self.path.name}.tmp")
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, sort_keys=True)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.path)
            except Exception as exc:
                try:
                    if tmp_path.exists():
                        tmp_path.unlink()
                except Exception:
                    pass
                raise AuditIntegrityOperationError(
                    "TRUST_REFERENCE_PERSISTENCE_FAILED",
                    f"Failed to persist independent trust reference atomically: {exc}",
                    http_status=500,
                ) from exc

    def update_highest_checkpoint(self, checkpoint: Dict[str, Any]) -> Dict[str, Any]:
        with self._io_lock:
            current = self.load()
            prev = current.get("highest_confirmed_checkpoint")
            if prev is not None:
                if (
                    int(checkpoint["anchor_index"]) < int(prev["anchor_index"])
                    or int(checkpoint["committed_sequence"]) < int(prev["committed_sequence"])
                ):
                    raise AuditIntegrityOperationError(
                        "TRUST_CONTEXT_MISMATCH",
                        "Refusing to move highest trusted checkpoint backward.",
                        http_status=409,
                        details={"previous": prev, "candidate": checkpoint},
                    )
                if (
                    int(checkpoint["anchor_index"]) == int(prev["anchor_index"])
                    and (
                        int(checkpoint["committed_sequence"]) != int(prev["committed_sequence"])
                        or checkpoint["chain_head_hash"] != prev["chain_head_hash"]
                    )
                ):
                    raise AuditIntegrityOperationError(
                        "TRUST_CONTEXT_MISMATCH",
                        "Conflicting checkpoint update at same anchor_index.",
                        http_status=409,
                    )
            current["highest_confirmed_checkpoint"] = checkpoint
            current["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            self.save_atomic(current)
            return current


class AuditIntegrityService:
    """Coordinates manual blockchain anchoring and independent audit verification."""

    def __init__(
        self,
        audit_service: AuditService,
        anchor_client: Optional[AuditAnchorClient],
        trust_context_path: Path,
        deployment_metadata: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.audit_service = audit_service
        self.anchor_client = anchor_client
        self.trust_manager = TrustReferenceManager(trust_context_path)
        self.deployment_metadata = dict(deployment_metadata) if deployment_metadata is not None else None
        self._anchor_op_lock = threading.Lock()
        self._last_verification_result: Optional[Dict[str, Any]] = None

    def _require_client(self) -> AuditAnchorClient:
        if self.anchor_client is None:
            raise AuditIntegrityOperationError(
                "AUDIT_BLOCKCHAIN_UNAVAILABLE",
                "AuditAnchorClient is not configured or blockchain RPC is unavailable.",
                http_status=503,
            )
        return self.anchor_client

    def initialize_trust_context(self, *, allow_existing_anchors: bool = False) -> Dict[str, Any]:
        """Explicitly establish first-time independent trust reference outside audit.db."""
        if self.trust_manager.exists():
            raise AuditIntegrityOperationError(
                "TRUST_ALREADY_INITIALIZED",
                "Independent trust reference already exists; refusing to silently overwrite.",
                http_status=409,
            )

        client = self._require_client()
        snapshot = self.audit_service.get_integrity_verification_snapshot()
        if snapshot["local_chain_status"] != "LOCAL_CHAIN_VALID" or not snapshot["stream_id"]:
            raise AuditIntegrityOperationError(
                "LOCAL_CHAIN_INVALID",
                "Cannot establish trust context on an invalid local audit chain.",
                http_status=409,
                details={"mismatches": snapshot["mismatches"]},
            )
        if snapshot["legacy_snapshot_status"] != "LEGACY_SNAPSHOT_MATCH":
            raise AuditIntegrityOperationError(
                "LOCAL_CHAIN_INVALID",
                "Cannot establish trust context when legacy snapshot commitment mismatches.",
                http_status=409,
                details={"mismatches": snapshot["mismatches"]},
            )

        try:
            live_ctx = client.validate_deployment_context(self.deployment_metadata)
        except AuditAnchorError as exc:
            status = 503 if exc.error_code == "AUDIT_BLOCKCHAIN_UNAVAILABLE" else 409
            raise AuditIntegrityOperationError(exc.error_code, exc.message, http_status=status, details=exc.details) from exc

        stream_id = snapshot["stream_id"]
        stream_key_hex = stream_id_to_bytes32(stream_id).hex().lower()

        try:
            existing_count = client.get_anchor_count(stream_id)
        except AuditAnchorError as exc:
            status = 503 if exc.error_code == "AUDIT_BLOCKCHAIN_UNAVAILABLE" else 409
            raise AuditIntegrityOperationError(exc.error_code, exc.message, http_status=status, details=exc.details) from exc

        if existing_count > 0 and not allow_existing_anchors:
            raise AuditIntegrityOperationError(
                "TRUST_CONTEXT_MISMATCH",
                f"Candidate stream already has {existing_count} on-chain checkpoint(s); rejecting unexpected existing history.",
                http_status=409,
                details={"existing_anchor_count": existing_count},
            )

        highest_cp: Optional[Dict[str, Any]] = None
        if existing_count > 0 and allow_existing_anchors:
            _, _, adopt_mismatches = self._verify_on_chain_checkpoints(
                stream_id=stream_id,
                expected_stream_key=stream_key_hex,
                expected_owner=live_ctx["owner_address"],
                on_chain_count=existing_count,
                snapshot=snapshot,
                client=client,
            )
            if adopt_mismatches:
                raise AuditIntegrityOperationError(
                    "ANCHORED_HISTORY_MISMATCH",
                    "Cannot adopt existing on-chain checkpoints that fail independent verification.",
                    http_status=409,
                    details={"mismatches": adopt_mismatches},
                )
            latest_cp = client.get_anchor(stream_id, existing_count)
            highest_cp = {
                "anchor_index": latest_cp["anchor_index"],
                "committed_sequence": latest_cp["committed_sequence"],
                "chain_head_hash": latest_cp["chain_head_hash"],
                "previous_anchor_hash": latest_cp["previous_anchor_hash"],
                "schema_version": latest_cp["schema_version"],
                "transaction_hash": None,
                "block_number": None,
                "block_hash": None,
            }

        dep_ctx = {
            "contract_address": live_ctx["contract_address"],
            "chain_id": live_ctx["chain_id"],
            "genesis_block_hash": live_ctx["genesis_block_hash"],
            "runtime_bytecode_sha256": live_ctx["runtime_bytecode_sha256"],
            "owner_address": live_ctx["owner_address"],
            "deployment_tx_hash": (self.deployment_metadata or {}).get("deployment_tx_hash"),
            "deployment_block_number": (self.deployment_metadata or {}).get("deployment_block_number"),
            "deployment_block_hash": (self.deployment_metadata or {}).get("deployment_block_hash"),
        }
        dep_ctx["deployment_context_id"] = _compute_deployment_context_id(dep_ctx)

        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        trust_data = {
            "trust_schema_version": TRUST_REFERENCE_SCHEMA_VERSION,
            "expected_stream_id": stream_id,
            "expected_stream_key": stream_key_hex,
            "deployment_context": dep_ctx,
            "highest_confirmed_checkpoint": highest_cp,
            "initialized_at": now,
            "updated_at": now,
        }
        self.trust_manager.save_atomic(trust_data)
        return trust_data

    def _validate_trust_against_snapshot_and_chain(
        self,
        trust_ref: Dict[str, Any],
        snapshot: Dict[str, Any],
        client: AuditAnchorClient,
    ) -> Tuple[Dict[str, Any], int]:
        """Validate stream identity, deployment context, and trusted checkpoint presence."""
        if snapshot.get("stream_id") != trust_ref["expected_stream_id"]:
            raise AuditIntegrityOperationError(
                "TRUST_CONTEXT_MISMATCH",
                "Operational audit stream_id does not match independent trust reference.",
                http_status=409,
                details={
                    "expected_stream_id": trust_ref["expected_stream_id"],
                    "observed_stream_id": snapshot.get("stream_id"),
                },
            )

        dep_ctx = trust_ref["deployment_context"]
        try:
            live_ctx = client.validate_deployment_context(dep_ctx)
        except AuditAnchorError as exc:
            status = 503 if exc.error_code == "AUDIT_BLOCKCHAIN_UNAVAILABLE" else 409
            raise AuditIntegrityOperationError(exc.error_code, exc.message, http_status=status, details=exc.details) from exc

        on_chain_count = client.get_anchor_count(trust_ref["expected_stream_id"])
        trusted_cp = trust_ref.get("highest_confirmed_checkpoint")
        if trusted_cp is not None:
            trusted_idx = int(trusted_cp["anchor_index"])
            if on_chain_count < trusted_idx:
                raise AuditIntegrityOperationError(
                    "ANCHOR_ROLLBACK_DETECTED",
                    f"Blockchain reports {on_chain_count} checkpoint(s), fewer than trusted anchor_index {trusted_idx}.",
                    http_status=409,
                    details={"on_chain_count": on_chain_count, "trusted_anchor_index": trusted_idx},
                )
            on_chain_cp = client.get_anchor(trust_ref["expected_stream_id"], trusted_idx)
            if (
                int(on_chain_cp["committed_sequence"]) != int(trusted_cp["committed_sequence"])
                or on_chain_cp["chain_head_hash"] != trusted_cp["chain_head_hash"]
                or on_chain_cp["previous_anchor_hash"] != trusted_cp["previous_anchor_hash"]
                or int(on_chain_cp["schema_version"]) != int(trusted_cp["schema_version"])
            ):
                raise AuditIntegrityOperationError(
                    "TRUST_CONTEXT_MISMATCH",
                    f"On-chain checkpoint #{trusted_idx} does not match independently retained trust reference.",
                    http_status=409,
                    details={"trusted": trusted_cp, "on_chain": on_chain_cp},
                )
        return live_ctx, on_chain_count

    def _verify_on_chain_checkpoints(
        self,
        stream_id: str,
        expected_stream_key: str,
        expected_owner: str,
        on_chain_count: int,
        snapshot: Dict[str, Any],
        client: AuditAnchorClient,
    ) -> Tuple[int, Optional[str], List[str]]:
        """Verify all checkpoints 1..on_chain_count against local recomputed sequence hashes."""
        mismatches: List[str] = []
        prev_hash = GENESIS_HASH
        prev_seq = 0
        verified_seq = 0
        latest_hash: Optional[str] = None
        seq_hashes: Dict[int, str] = snapshot.get("sequence_hashes", {})

        for idx in range(1, on_chain_count + 1):
            cp = client.get_anchor(stream_id, idx)
            if cp["stream_id_bytes32"] != expected_stream_key:
                mismatches.append(f"Anchor #{idx} stream_key mismatch.")
            if int(cp["anchor_index"]) != idx:
                mismatches.append(f"Anchor #{idx} index mismatch ({cp['anchor_index']}).")
            seq = int(cp["committed_sequence"])
            if seq <= prev_seq:
                mismatches.append(f"Anchor #{idx} sequence {seq} not strictly > {prev_seq}.")
            if cp["previous_anchor_hash"] != prev_hash:
                mismatches.append(f"Anchor #{idx} previous_anchor_hash discontinuity.")
            if int(cp["schema_version"]) != int(snapshot["schema_version"]):
                mismatches.append(f"Anchor #{idx} schema_version mismatch.")
            if cp["anchorer"].lower() != expected_owner.lower():
                mismatches.append(f"Anchor #{idx} unexpected anchorer {cp['anchorer']}.")

            local_hash_at_seq = seq_hashes.get(seq)
            if local_hash_at_seq is None:
                mismatches.append(
                    f"Anchored sequence {seq} (anchor #{idx}) missing or invalid in local audit history."
                )
            elif local_hash_at_seq != cp["chain_head_hash"]:
                mismatches.append(
                    f"Tampering detected at sequence {seq}: local hash {local_hash_at_seq[:12]}... != on-chain anchor #{idx} {cp['chain_head_hash'][:12]}...."
                )

            prev_seq = seq
            prev_hash = cp["chain_head_hash"]
            if not mismatches:
                verified_seq = seq
                latest_hash = cp["chain_head_hash"]

        return verified_seq, latest_hash, mismatches

    def _reconcile_unresolved_locked(
        self,
        trust_ref: Dict[str, Any],
        client: AuditAnchorClient,
    ) -> Optional[Dict[str, Any]]:
        """Reconcile any PREPARED / SUBMITTED / CONFIRMATION_UNCERTAIN local lifecycle rows (R01-R12)."""
        unresolved = self.audit_service.get_unresolved_anchors()
        stream_id = trust_ref["expected_stream_id"]
        dep_ctx = trust_ref["deployment_context"]

        for rec in unresolved:
            lid = rec["local_anchor_id"]
            tx_hash = rec.get("transaction_hash")
            exp_idx = int(rec["expected_anchor_index"])

            if tx_hash:
                tx_info = client.get_transaction_status(tx_hash)
                state = tx_info["state"]
                if state == "CONFIRMED":
                    try:
                        confirmed = client.confirm_anchor_tx(
                            tx_hash=tx_hash,
                            stream_id=stream_id,
                            committed_sequence=int(rec["committed_sequence"]),
                            chain_head_hash=rec["chain_head_hash"],
                            previous_anchor_hash=rec["previous_anchor_hash"],
                            schema_version=int(rec["schema_version"]),
                            sender_address=dep_ctx["owner_address"],
                        )
                        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                        self.audit_service.update_anchor_lifecycle(
                            lid,
                            transaction_status="CONFIRMED",
                            block_number=confirmed["block_number"],
                            block_hash=confirmed["block_hash"],
                            anchored_at=confirmed["anchored_at"],
                            confirmed_at=now,
                            error_code=None,
                            error_details=None,
                        )
                        self.trust_manager.update_highest_checkpoint({
                            "anchor_index": confirmed["anchor_index"],
                            "committed_sequence": confirmed["committed_sequence"],
                            "chain_head_hash": confirmed["chain_head_hash"],
                            "previous_anchor_hash": confirmed["previous_anchor_hash"],
                            "schema_version": confirmed["schema_version"],
                            "transaction_hash": confirmed["tx_hash"],
                            "block_number": confirmed["block_number"],
                            "block_hash": confirmed["block_hash"],
                        })
                    except AuditAnchorError as exc:
                        self.audit_service.update_anchor_lifecycle(
                            lid,
                            transaction_status="FAILED",
                            error_code=exc.error_code,
                            error_details=exc.message,
                        )
                elif state == "FAILED":
                    self.audit_service.update_anchor_lifecycle(
                        lid,
                        transaction_status="FAILED",
                        block_number=tx_info.get("block_number"),
                        block_hash=tx_info.get("block_hash"),
                        error_code="ANCHOR_RECEIPT_FAILED",
                        error_details="On-chain transaction receipt reported status=0.",
                    )
                elif state == "PENDING":
                    updated = self.audit_service.update_anchor_lifecycle(
                        lid,
                        transaction_status="CONFIRMATION_UNCERTAIN",
                        error_code="ANCHOR_RECEIPT_TIMEOUT",
                        error_details="Submitted transaction is still pending on-chain.",
                    )
                    return updated
                else:
                    # NOT_FOUND tx_hash: inspect on-chain checkpoint at expected index
                    if client.get_anchor_count(stream_id) >= exp_idx:
                        on_chain = client.get_anchor(stream_id, exp_idx)
                        if (
                            int(on_chain["committed_sequence"]) == int(rec["committed_sequence"])
                            and on_chain["chain_head_hash"] == rec["chain_head_hash"]
                        ):
                            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                            self.audit_service.update_anchor_lifecycle(
                                lid,
                                transaction_status="CONFIRMED",
                                anchored_at=on_chain["anchored_at"],
                                confirmed_at=now,
                            )
                            self.trust_manager.update_highest_checkpoint({
                                "anchor_index": on_chain["anchor_index"],
                                "committed_sequence": on_chain["committed_sequence"],
                                "chain_head_hash": on_chain["chain_head_hash"],
                                "previous_anchor_hash": on_chain["previous_anchor_hash"],
                                "schema_version": on_chain["schema_version"],
                                "transaction_hash": tx_hash,
                                "block_number": rec.get("block_number"),
                                "block_hash": rec.get("block_hash"),
                            })
                            continue
                    updated = self.audit_service.update_anchor_lifecycle(
                        lid,
                        transaction_status="CONFIRMATION_UNCERTAIN",
                        error_code="ANCHOR_RECEIPT_TIMEOUT",
                        error_details="Transaction hash not yet indexed or missing receipt.",
                    )
                    return updated
            else:
                # PREPARED without tx_hash: inspect chain at expected_anchor_index
                if client.get_anchor_count(stream_id) >= exp_idx:
                    on_chain = client.get_anchor(stream_id, exp_idx)
                    if (
                        int(on_chain["committed_sequence"]) == int(rec["committed_sequence"])
                        and on_chain["chain_head_hash"] == rec["chain_head_hash"]
                        and on_chain["previous_anchor_hash"] == rec["previous_anchor_hash"]
                    ):
                        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                        self.audit_service.update_anchor_lifecycle(
                            lid,
                            transaction_status="CONFIRMED",
                            anchored_at=on_chain["anchored_at"],
                            confirmed_at=now,
                        )
                        self.trust_manager.update_highest_checkpoint({
                            "anchor_index": on_chain["anchor_index"],
                            "committed_sequence": on_chain["committed_sequence"],
                            "chain_head_hash": on_chain["chain_head_hash"],
                            "previous_anchor_hash": on_chain["previous_anchor_hash"],
                            "schema_version": on_chain["schema_version"],
                            "transaction_hash": None,
                            "block_number": None,
                            "block_hash": None,
                        })
                    else:
                        raise AuditIntegrityOperationError(
                            "TRUST_CONTEXT_MISMATCH",
                            f"Unexpected on-chain checkpoint found at index {exp_idx} during PREPARED recovery.",
                            http_status=409,
                            details={"prepared": rec, "on_chain": on_chain},
                        )
                else:
                    updated = self.audit_service.update_anchor_lifecycle(
                        lid,
                        transaction_status="CONFIRMATION_UNCERTAIN",
                        error_code="PREPARED_HASH_UNKNOWN",
                        error_details="Prepared anchor interrupted before tx_hash persistence; outcome uncertain on-chain.",
                    )
                    return updated

        # Also sync highest_confirmed_checkpoint if local CONFIRMED anchor exceeds trust_ref (R09),
        # but ONLY after independently verifying on-chain checkpoint AND recomputed local history.
        latest_local_confirmed = self.audit_service.get_latest_confirmed_anchor()
        trusted_cp = trust_ref.get("highest_confirmed_checkpoint")
        if latest_local_confirmed is not None:
            loc_idx = int(latest_local_confirmed["expected_anchor_index"])
            if trusted_cp is None or loc_idx > int(trusted_cp["anchor_index"]):
                if client.get_anchor_count(stream_id) < loc_idx:
                    raise AuditIntegrityOperationError(
                        "TRUST_CONTEXT_MISMATCH",
                        f"Local CONFIRMED anchor #{loc_idx} has no matching on-chain checkpoint.",
                        http_status=409,
                    )
                on_chain = client.get_anchor(stream_id, loc_idx)
                snapshot = self.audit_service.get_integrity_verification_snapshot()
                seq = int(on_chain["committed_sequence"])
                if (
                    snapshot["local_chain_status"] == "LOCAL_CHAIN_VALID"
                    and int(on_chain["committed_sequence"]) == int(latest_local_confirmed["committed_sequence"])
                    and on_chain["chain_head_hash"] == latest_local_confirmed["chain_head_hash"]
                    and on_chain["anchorer"].lower() == dep_ctx["owner_address"].lower()
                    and snapshot["sequence_hashes"].get(seq) == on_chain["chain_head_hash"]
                ):
                    self.trust_manager.update_highest_checkpoint({
                        "anchor_index": on_chain["anchor_index"],
                        "committed_sequence": on_chain["committed_sequence"],
                        "chain_head_hash": on_chain["chain_head_hash"],
                        "previous_anchor_hash": on_chain["previous_anchor_hash"],
                        "schema_version": on_chain["schema_version"],
                        "transaction_hash": latest_local_confirmed.get("transaction_hash"),
                        "block_number": latest_local_confirmed.get("block_number"),
                        "block_hash": latest_local_confirmed.get("block_hash"),
                    })
                else:
                    raise AuditIntegrityOperationError(
                        "TRUST_CONTEXT_MISMATCH",
                        f"Local CONFIRMED anchor #{loc_idx} failed independent on-chain/local verification.",
                        http_status=409,
                    )
        return None

    def verify_integrity(self) -> Dict[str, Any]:
        """Run full independent verification across local SQLite, trust reference, and blockchain."""
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        snapshot = self.audit_service.get_integrity_verification_snapshot()
        unresolved = self.audit_service.get_unresolved_anchors()
        anchor_op_status = (
            unresolved[-1]["transaction_status"]
            if unresolved
            else ("CONFIRMED" if self.audit_service.get_latest_confirmed_anchor() else "IDLE")
        )

        # 1. Check trust reference
        try:
            trust_ref = self.trust_manager.load()
            trust_status = "TRUST_VALID"
        except AuditIntegrityOperationError as exc:
            overall = exc.error_code if exc.error_code == "TRUST_NOT_INITIALIZED" else "TRUST_CONTEXT_MISMATCH"
            res = self._build_status_payload(
                overall_status=overall,
                local_chain_status=snapshot["local_chain_status"],
                legacy_snapshot_status=snapshot["legacy_snapshot_status"],
                blockchain_verification_status="NOT_VERIFIED",
                trust_context_status=exc.error_code,
                anchor_operation_status=anchor_op_status,
                snapshot=snapshot,
                latest_anchor_index=0,
                verified_through_sequence=0,
                latest_anchor_hash=None,
                blockchain_available=False,
                mismatches=snapshot["mismatches"] + [exc.message],
                ts=ts,
                is_cached=False,
            )
            self._last_verification_result = res
            return res

        # 2. Check stream identity & blockchain
        if snapshot["stream_id"] != trust_ref["expected_stream_id"]:
            res = self._build_status_payload(
                overall_status="TRUST_CONTEXT_MISMATCH",
                local_chain_status=snapshot["local_chain_status"],
                legacy_snapshot_status=snapshot["legacy_snapshot_status"],
                blockchain_verification_status="FAILED",
                trust_context_status="TRUST_CONTEXT_MISMATCH",
                anchor_operation_status=anchor_op_status,
                snapshot=snapshot,
                latest_anchor_index=0,
                verified_through_sequence=0,
                latest_anchor_hash=None,
                blockchain_available=False,
                mismatches=snapshot["mismatches"] + ["Operational stream_id does not match independent trust reference."],
                ts=ts,
                is_cached=False,
            )
            self._last_verification_result = res
            return res

        if self.anchor_client is None or not self.anchor_client.is_connected():
            res = self._build_status_payload(
                overall_status="BLOCKCHAIN_UNAVAILABLE",
                local_chain_status=snapshot["local_chain_status"],
                legacy_snapshot_status=snapshot["legacy_snapshot_status"],
                blockchain_verification_status="BLOCKCHAIN_UNAVAILABLE",
                trust_context_status="TRUST_VALID",
                anchor_operation_status=anchor_op_status,
                snapshot=snapshot,
                latest_anchor_index=(trust_ref.get("highest_confirmed_checkpoint") or {}).get("anchor_index", 0),
                verified_through_sequence=0,
                latest_anchor_hash=(trust_ref.get("highest_confirmed_checkpoint") or {}).get("chain_head_hash"),
                blockchain_available=False,
                mismatches=snapshot["mismatches"],
                ts=ts,
                is_cached=False,
            )
            self._last_verification_result = res
            return res

        try:
            live_ctx, on_chain_count = self._validate_trust_against_snapshot_and_chain(
                trust_ref, snapshot, self.anchor_client
            )
        except AuditIntegrityOperationError as exc:
            overall = "BLOCKCHAIN_UNAVAILABLE" if exc.error_code == "AUDIT_BLOCKCHAIN_UNAVAILABLE" else "TRUST_CONTEXT_MISMATCH"
            res = self._build_status_payload(
                overall_status=overall,
                local_chain_status=snapshot["local_chain_status"],
                legacy_snapshot_status=snapshot["legacy_snapshot_status"],
                blockchain_verification_status="FAILED",
                trust_context_status=exc.error_code,
                anchor_operation_status=anchor_op_status,
                snapshot=snapshot,
                latest_anchor_index=0,
                verified_through_sequence=0,
                latest_anchor_hash=None,
                blockchain_available=(overall != "BLOCKCHAIN_UNAVAILABLE"),
                mismatches=snapshot["mismatches"] + [exc.message],
                ts=ts,
                is_cached=False,
            )
            self._last_verification_result = res
            return res

        # 3. Verify all on-chain checkpoints against recomputed local hashes
        verified_seq, latest_hash, bc_mismatches = self._verify_on_chain_checkpoints(
            stream_id=trust_ref["expected_stream_id"],
            expected_stream_key=trust_ref["expected_stream_key"],
            expected_owner=live_ctx["owner_address"],
            on_chain_count=on_chain_count,
            snapshot=snapshot,
            client=self.anchor_client,
        )

        all_mismatches = list(snapshot["mismatches"]) + bc_mismatches
        legacy_status = snapshot["legacy_snapshot_status"]
        if legacy_status == "LEGACY_SNAPSHOT_MATCH" and on_chain_count > 0 and verified_seq >= 1 and not bc_mismatches:
            legacy_status = "LEGACY_SNAPSHOT_ANCHORED"

        if snapshot["local_chain_status"] != "LOCAL_CHAIN_VALID" or bc_mismatches or snapshot["legacy_snapshot_status"] != "LEGACY_SNAPSHOT_MATCH":
            overall = "TAMPERING_DETECTED"
            bc_status = "TAMPERING_DETECTED" if bc_mismatches else "VERIFIED_ANCHORS"
        elif any(r["transaction_status"] == "CONFIRMATION_UNCERTAIN" for r in unresolved):
            overall = "CONFIRMATION_UNCERTAIN"
            bc_status = "VERIFIED_ANCHORS" if on_chain_count > 0 else "NO_ANCHORS"
        elif on_chain_count == 0:
            overall = "NO_ANCHORS"
            bc_status = "NO_ANCHORS"
        elif verified_seq < snapshot["local_head_sequence"]:
            overall = "PENDING_UNANCHORED_HISTORY"
            bc_status = "VERIFIED_ANCHORS"
        else:
            overall = "VERIFIED_ANCHORED_HISTORY"
            bc_status = "VERIFIED_ANCHORS"

        res = self._build_status_payload(
            overall_status=overall,
            local_chain_status=snapshot["local_chain_status"],
            legacy_snapshot_status=legacy_status,
            blockchain_verification_status=bc_status,
            trust_context_status=trust_status,
            anchor_operation_status=anchor_op_status,
            snapshot=snapshot,
            latest_anchor_index=on_chain_count,
            verified_through_sequence=verified_seq,
            latest_anchor_hash=latest_hash,
            blockchain_available=True,
            mismatches=all_mismatches,
            ts=ts,
            is_cached=False,
        )
        self._last_verification_result = res
        return res

    def get_integrity_status(self) -> Dict[str, Any]:
        """Read-only status snapshot clearly distinguishing cached verification from current local counts."""
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        snapshot = self.audit_service.get_integrity_verification_snapshot()
        unresolved = self.audit_service.get_unresolved_anchors()
        latest_confirmed = self.audit_service.get_latest_confirmed_anchor()
        anchor_op_status = (
            unresolved[-1]["transaction_status"]
            if unresolved
            else ("CONFIRMED" if latest_confirmed else "IDLE")
        )

        trust_valid = False
        trust_status = "TRUST_NOT_INITIALIZED"
        trusted_seq = 0
        trusted_idx = 0
        trusted_hash = None
        if self.trust_manager.exists():
            try:
                tref = self.trust_manager.load()
                if tref["expected_stream_id"] == snapshot.get("stream_id"):
                    trust_valid = True
                    trust_status = "TRUST_VALID"
                    cp = tref.get("highest_confirmed_checkpoint")
                    if cp:
                        trusted_idx = int(cp["anchor_index"])
                        trusted_seq = int(cp["committed_sequence"])
                        trusted_hash = cp["chain_head_hash"]
                else:
                    trust_status = "TRUST_CONTEXT_MISMATCH"
            except AuditIntegrityOperationError as exc:
                trust_status = exc.error_code

        if snapshot["local_chain_status"] != "LOCAL_CHAIN_VALID" or snapshot["legacy_snapshot_status"] != "LEGACY_SNAPSHOT_MATCH":
            overall = "TAMPERING_DETECTED"
        elif not trust_valid:
            overall = trust_status if trust_status == "TRUST_NOT_INITIALIZED" else "TRUST_CONTEXT_MISMATCH"
        elif unresolved and any(r["transaction_status"] == "CONFIRMATION_UNCERTAIN" for r in unresolved):
            overall = "CONFIRMATION_UNCERTAIN"
        elif trusted_idx == 0:
            overall = "NO_ANCHORS"
        elif snapshot["local_head_sequence"] > trusted_seq:
            overall = "PENDING_UNANCHORED_HISTORY"
        else:
            overall = "VERIFIED_ANCHORED_HISTORY"

        payload = self._build_status_payload(
            overall_status=overall,
            local_chain_status=snapshot["local_chain_status"],
            legacy_snapshot_status=snapshot["legacy_snapshot_status"],
            blockchain_verification_status=(
                self._last_verification_result["blockchain_verification_status"]
                if self._last_verification_result is not None
                else "CACHED_UNVERIFIED"
            ),
            trust_context_status=trust_status,
            anchor_operation_status=anchor_op_status,
            snapshot=snapshot,
            latest_anchor_index=trusted_idx,
            verified_through_sequence=trusted_seq,
            latest_anchor_hash=trusted_hash,
            blockchain_available=bool(self.anchor_client and self.anchor_client.is_connected()),
            mismatches=snapshot["mismatches"],
            ts=ts,
            is_cached=True,
        )
        payload["cached_verification"] = self._last_verification_result
        return payload

    def anchor_pending(self) -> Dict[str, Any]:
        """Explicit manual checkpoint anchoring workflow (Steps 1-19)."""
        if not self._anchor_op_lock.acquire(blocking=False):
            raise AuditIntegrityOperationError(
                "CONCURRENT_ANCHOR_IN_PROGRESS",
                "Another manual anchor operation is already in progress.",
                http_status=409,
            )
        try:
            # 1. Validate independent trust context
            trust_ref = self.trust_manager.load()
            client = self._require_client()
            stream_id = trust_ref["expected_stream_id"]
            dep_ctx = trust_ref["deployment_context"]

            # 2. Reconcile unresolved previous submissions
            uncertain = self._reconcile_unresolved_locked(trust_ref, client)
            if uncertain is not None:
                raise AuditIntegrityOperationError(
                    "CONFIRMATION_UNCERTAIN",
                    "Previous anchor transaction confirmation is uncertain; reconcile before submitting another anchor.",
                    http_status=409,
                    details={
                        "local_anchor_id": uncertain["local_anchor_id"],
                        "transaction_hash": uncertain.get("transaction_hash"),
                    },
                )
            trust_ref = self.trust_manager.load()

            # 3. Validate deployment context & 4. Obtain consistent local verification snapshot
            snapshot = self.audit_service.get_integrity_verification_snapshot()
            if snapshot["local_chain_status"] != "LOCAL_CHAIN_VALID" or snapshot["legacy_snapshot_status"] != "LEGACY_SNAPSHOT_MATCH":
                raise AuditIntegrityOperationError(
                    "LOCAL_CHAIN_INVALID",
                    "Refusing to anchor an invalid or tampered local audit chain.",
                    http_status=409,
                    details={"mismatches": snapshot["mismatches"]},
                )

            # 5. Verify all previously anchored history
            live_ctx, on_chain_count = self._validate_trust_against_snapshot_and_chain(
                trust_ref, snapshot, client
            )
            verified_seq, latest_hash, bc_mismatches = self._verify_on_chain_checkpoints(
                stream_id=stream_id,
                expected_stream_key=trust_ref["expected_stream_key"],
                expected_owner=live_ctx["owner_address"],
                on_chain_count=on_chain_count,
                snapshot=snapshot,
                client=client,
            )
            if bc_mismatches:
                raise AuditIntegrityOperationError(
                    "ANCHORED_HISTORY_MISMATCH",
                    "Previously anchored history failed verification; refusing new anchor submission.",
                    http_status=409,
                    details={"mismatches": bc_mismatches},
                )

            # 6. Determine eligible unanchored chain head
            target_seq = int(snapshot["local_head_sequence"])
            target_hash = snapshot["sequence_hashes"].get(target_seq)
            if target_seq <= verified_seq or not target_hash:
                raise AuditIntegrityOperationError(
                    "NO_PENDING_EVENTS",
                    "No eligible pending audit events to anchor.",
                    http_status=409,
                    details={"verified_through_sequence": verified_seq, "local_head_sequence": target_seq},
                )

            prev_anchor_hash = latest_hash if latest_hash is not None else GENESIS_HASH
            expected_index = on_chain_count + 1
            local_anchor_id = str(uuid.uuid4())

            # 9. Persist PREPARED lifecycle record
            self.audit_service.create_prepared_anchor(
                local_anchor_id=local_anchor_id,
                stream_id=stream_id,
                stream_key=trust_ref["expected_stream_key"],
                contract_address=dep_ctx["contract_address"],
                chain_id=int(dep_ctx["chain_id"]),
                deployment_context_id=dep_ctx["deployment_context_id"],
                expected_anchor_index=expected_index,
                committed_sequence=target_seq,
                chain_head_hash=target_hash,
                previous_anchor_hash=prev_anchor_hash,
                schema_version=int(snapshot["schema_version"]),
            )

            # 10. Submit transaction & 11. Persist tx_hash immediately
            try:
                sub = client.submit_anchor_tx(
                    stream_id=stream_id,
                    committed_sequence=target_seq,
                    chain_head_hash=target_hash,
                    previous_anchor_hash=prev_anchor_hash,
                    schema_version=int(snapshot["schema_version"]),
                    sender_address=dep_ctx["owner_address"],
                )
            except AuditAnchorError as exc:
                self.audit_service.update_anchor_lifecycle(
                    local_anchor_id,
                    transaction_status="FAILED",
                    error_code=exc.error_code,
                    error_details=exc.message,
                )
                status = 503 if exc.error_code == "AUDIT_BLOCKCHAIN_UNAVAILABLE" else 409
                raise AuditIntegrityOperationError(exc.error_code, exc.message, http_status=status, details=exc.details) from exc

            submitted_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            self.audit_service.update_anchor_lifecycle(
                local_anchor_id,
                transaction_hash=sub["tx_hash"],
                transaction_status="SUBMITTED",
                submitted_at=submitted_at,
            )

            # 12-16. Wait receipt, validate event, read back checkpoint
            try:
                confirmed = client.confirm_anchor_tx(
                    tx_hash=sub["tx_hash"],
                    stream_id=stream_id,
                    committed_sequence=target_seq,
                    chain_head_hash=target_hash,
                    previous_anchor_hash=prev_anchor_hash,
                    schema_version=int(snapshot["schema_version"]),
                    sender_address=dep_ctx["owner_address"],
                )
            except AuditAnchorError as exc:
                if exc.error_code == "ANCHOR_RECEIPT_TIMEOUT":
                    self.audit_service.update_anchor_lifecycle(
                        local_anchor_id,
                        transaction_status="CONFIRMATION_UNCERTAIN",
                        error_code=exc.error_code,
                        error_details=exc.message,
                    )
                    raise AuditIntegrityOperationError(
                        "CONFIRMATION_UNCERTAIN",
                        exc.message,
                        http_status=504,
                        details={"local_anchor_id": local_anchor_id, "tx_hash": sub["tx_hash"]},
                    ) from exc
                self.audit_service.update_anchor_lifecycle(
                    local_anchor_id,
                    transaction_status="FAILED",
                    error_code=exc.error_code,
                    error_details=exc.message,
                )
                status = 503 if exc.error_code == "AUDIT_BLOCKCHAIN_UNAVAILABLE" else 409
                raise AuditIntegrityOperationError(exc.error_code, exc.message, http_status=status, details=exc.details) from exc

            # 17. Persist CONFIRMED lifecycle status
            confirmed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            record = self.audit_service.update_anchor_lifecycle(
                local_anchor_id,
                transaction_status="CONFIRMED",
                expected_anchor_index=confirmed["anchor_index"],
                block_number=confirmed["block_number"],
                block_hash=confirmed["block_hash"],
                anchored_at=confirmed["anchored_at"],
                confirmed_at=confirmed_at,
                error_code=None,
                error_details=None,
            )

            # 18. Update independent trusted checkpoint reference atomically
            self.trust_manager.update_highest_checkpoint({
                "anchor_index": confirmed["anchor_index"],
                "committed_sequence": confirmed["committed_sequence"],
                "chain_head_hash": confirmed["chain_head_hash"],
                "previous_anchor_hash": confirmed["previous_anchor_hash"],
                "schema_version": confirmed["schema_version"],
                "transaction_hash": confirmed["tx_hash"],
                "block_number": confirmed["block_number"],
                "block_hash": confirmed["block_hash"],
            })

            return {
                "anchored": True,
                "local_anchor_id": local_anchor_id,
                "anchor_index": confirmed["anchor_index"],
                "committed_sequence": confirmed["committed_sequence"],
                "chain_head_hash": confirmed["chain_head_hash"],
                "previous_anchor_hash": confirmed["previous_anchor_hash"],
                "transaction_hash": confirmed["tx_hash"],
                "block_number": confirmed["block_number"],
                "block_hash": confirmed["block_hash"],
                "gas_used": confirmed["gas_used"],
                "transaction_status": record["transaction_status"],
                "stream_id": stream_id,
            }
        finally:
            self._anchor_op_lock.release()

    def list_anchors(self, limit: int = 50, offset: int = 0, status_filter: Optional[str] = None) -> Dict[str, Any]:
        anchors, total = self.audit_service.list_anchors(limit=limit, offset=offset, status_filter=status_filter)
        return {"total": total, "limit": limit, "offset": offset, "anchors": anchors}

    def get_anchor_record(self, local_anchor_id: str) -> Optional[Dict[str, Any]]:
        return self.audit_service.get_anchor_record(local_anchor_id)

    @staticmethod
    def _build_status_payload(
        *,
        overall_status: str,
        local_chain_status: str,
        legacy_snapshot_status: str,
        blockchain_verification_status: str,
        trust_context_status: str,
        anchor_operation_status: str,
        snapshot: Dict[str, Any],
        latest_anchor_index: int,
        verified_through_sequence: int,
        latest_anchor_hash: Optional[str],
        blockchain_available: bool,
        mismatches: List[str],
        ts: str,
        is_cached: bool,
    ) -> Dict[str, Any]:
        chained_count = int(snapshot.get("chained_record_count", 0))
        local_head_seq = int(snapshot.get("local_head_sequence", 0))
        anchored_chained = min(verified_through_sequence, chained_count) if verified_through_sequence > 0 else 0
        pending_chained = max(0, local_head_seq - verified_through_sequence)
        return {
            "overall_status": overall_status,
            "local_chain_status": local_chain_status,
            "legacy_snapshot_status": legacy_snapshot_status,
            "blockchain_verification_status": blockchain_verification_status,
            "trust_context_status": trust_context_status,
            "anchor_operation_status": anchor_operation_status,
            "stream_id": snapshot.get("stream_id"),
            "schema_version": int(snapshot.get("schema_version", AUDIT_SCHEMA_VERSION)),
            "total_event_count": int(snapshot.get("total_event_count", 0)),
            "legacy_record_count": int(snapshot.get("legacy_record_count", 0)),
            "chained_record_count": chained_count,
            "anchored_chained_count": anchored_chained,
            "pending_chained_count": pending_chained,
            "latest_anchor_index": int(latest_anchor_index),
            "verified_through_sequence": int(verified_through_sequence),
            "local_head_sequence": local_head_seq,
            "local_head_hash": snapshot.get("local_head_hash"),
            "latest_anchor_hash": latest_anchor_hash,
            "legacy_snapshot_digest": snapshot.get("legacy_snapshot_digest"),
            "blockchain_available": blockchain_available,
            "is_cached": is_cached,
            "verification_timestamp": ts,
            "mismatches": mismatches,
        }


def main() -> None:
    """Explicit operator CLI to initialize the independent audit trust reference."""
    import argparse
    from backend.config import settings

    parser = argparse.ArgumentParser(description="Operator CLI for AuditIntegrityService.")
    parser.add_argument("action", choices=("init-trust",), help="Explicit trust action.")
    parser.add_argument("--allow-existing-anchors", action="store_true", help="Verify and adopt existing on-chain anchors.")
    args = parser.parse_args()

    dep_meta = None
    if settings.AUDIT_ANCHOR_DEPLOYMENT_PATH.exists():
        dep_meta = json.loads(settings.AUDIT_ANCHOR_DEPLOYMENT_PATH.read_text(encoding="utf-8"))

    audit_svc = AuditService(db_path=settings.AUDIT_DB_PATH)
    client = AuditAnchorClient(
        rpc_url=settings.RPC_URL,
        contract_address=settings.AUDIT_ANCHOR_CONTRACT_ADDRESS,
        artifact_path=settings.AUDIT_ANCHOR_ARTIFACT_PATH,
        deployment_metadata=dep_meta,
    )
    svc = AuditIntegrityService(
        audit_service=audit_svc,
        anchor_client=client,
        trust_context_path=settings.AUDIT_TRUST_CONTEXT_PATH,
        deployment_metadata=dep_meta,
    )
    if args.action == "init-trust":
        res = svc.initialize_trust_context(allow_existing_anchors=args.allow_existing_anchors)
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
