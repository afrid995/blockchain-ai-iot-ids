"""Local append-oriented security audit event storage with SHA-256 hash chaining (Phase 7E.2).

CRITICAL ARCHITECTURAL BOUNDARY:
This audit store provides local canonical serialization, sequential SHA-256 hash chaining,
and legacy snapshot commitment inside SQLite (`WAL` mode).
It is NOT yet blockchain-anchored until Phase 7E.3/7E.4 (`AuditAnchorRegistry.sol`).
"""

from __future__ import annotations

import datetime
import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.audit_integrity import (
    AUDIT_SCHEMA_VERSION,
    GENESIS_HASH,
    LEGACY_SNAPSHOT_SCHEMA_VERSION,
    AuditSerializationError,
    compute_event_commitment,
    compute_legacy_snapshot_digest,
    parse_details_json_strict,
    validate_sha256_hex,
    validate_stream_id,
)


class AuditWriteError(RuntimeError):
    """Raised when mandatory audit persistence fails."""

    def __init__(self, message: str, error_code: str = "AUDIT_WRITE_FAILED") -> None:
        super().__init__(message)
        self.error_code = error_code


class AuditMigrationError(RuntimeError):
    """Raised when audit database migration or metadata validation fails."""

    def __init__(self, message: str, error_code: str = "AUDIT_MIGRATION_FAILED") -> None:
        super().__init__(message)
        self.error_code = error_code


class AuditService:
    """Thread-safe SQLite service for chained security audit logging and local verification."""

    _CHAIN_COLUMNS = (
        ("stream_id", "TEXT"),
        ("schema_version", "INTEGER"),
        ("sequence", "INTEGER"),
        ("previous_hash", "TEXT"),
        ("entry_hash", "TEXT"),
        ("integrity_scope", "TEXT"),
    )

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.RLock()
        self._init_db()

    def _get_connection(self, *, manual_tx: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            isolation_level=None if manual_tx else "",
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _create_base_tables(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS security_events (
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
                details_json TEXT,
                stream_id TEXT,
                schema_version INTEGER,
                sequence INTEGER,
                previous_hash TEXT,
                entry_hash TEXT,
                integrity_scope TEXT
            );
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_event_id ON security_events (event_id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events (timestamp);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON security_events (event_type);")
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_events_stream_seq
            ON security_events (stream_id, sequence)
            WHERE sequence IS NOT NULL;
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_stream_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                stream_id TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                genesis_hash TEXT NOT NULL,
                chain_head_sequence INTEGER NOT NULL,
                chain_head_hash TEXT NOT NULL,
                legacy_row_count INTEGER NOT NULL,
                legacy_max_id INTEGER NOT NULL,
                legacy_snapshot_digest TEXT NOT NULL,
                migrated_at TEXT NOT NULL
            );
            """
        )
        self._create_anchor_table(conn)

    @staticmethod
    def _create_anchor_table(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_anchors (
                local_anchor_id TEXT PRIMARY KEY,
                stream_id TEXT NOT NULL,
                stream_key TEXT NOT NULL,
                contract_address TEXT NOT NULL,
                chain_id INTEGER NOT NULL,
                deployment_context_id TEXT NOT NULL,
                expected_anchor_index INTEGER NOT NULL,
                committed_sequence INTEGER NOT NULL,
                chain_head_hash TEXT NOT NULL,
                previous_anchor_hash TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                transaction_hash TEXT UNIQUE,
                transaction_status TEXT NOT NULL,
                block_number INTEGER,
                block_hash TEXT,
                anchored_at INTEGER,
                created_at TEXT NOT NULL,
                submitted_at TEXT,
                confirmed_at TEXT,
                last_checked_at TEXT NOT NULL,
                error_code TEXT,
                error_details TEXT
            );
            """
        )
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_anchors_confirmed_idx
            ON audit_anchors (stream_id, contract_address, expected_anchor_index)
            WHERE transaction_status = 'CONFIRMED';
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_anchors_status ON audit_anchors (transaction_status, created_at);"
        )

    def _init_db(self) -> None:
        """Atomically initialize or migrate the SQLite audit database."""
        with self._write_lock:
            conn = self._get_connection(manual_tx=True)
            try:
                conn.execute("BEGIN IMMEDIATE;")

                tables = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table';"
                    ).fetchall()
                }
                has_events = "security_events" in tables
                has_meta = "audit_stream_meta" in tables

                if not has_events and has_meta:
                    raise AuditMigrationError(
                        "Corrupted audit schema: audit_stream_meta exists without security_events."
                    )

                if not has_events:
                    self._create_base_tables(conn)
                    stream_id = uuid.uuid4().hex
                    legacy_digest, legacy_count, legacy_max_id = compute_legacy_snapshot_digest([])
                    now_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    conn.execute(
                        """
                        INSERT INTO audit_stream_meta (
                            id, stream_id, schema_version, genesis_hash,
                            chain_head_sequence, chain_head_hash,
                            legacy_row_count, legacy_max_id, legacy_snapshot_digest, migrated_at
                        ) VALUES (1, ?, ?, ?, 0, ?, ?, ?, ?, ?);
                        """,
                        (
                            stream_id,
                            AUDIT_SCHEMA_VERSION,
                            GENESIS_HASH,
                            GENESIS_HASH,
                            legacy_count,
                            legacy_max_id,
                            legacy_digest,
                            now_ts,
                        ),
                    )
                    self._insert_baseline_in_tx(
                        conn=conn,
                        stream_id=stream_id,
                        legacy_count=legacy_count,
                        legacy_max_id=legacy_max_id,
                        legacy_digest=legacy_digest,
                        migrated_at=now_ts,
                    )
                    conn.execute("COMMIT;")
                    return

                existing_cols = {
                    r["name"]
                    for r in conn.execute("PRAGMA table_info(security_events);").fetchall()
                }
                chain_col_names = {c[0] for c in self._CHAIN_COLUMNS}
                present_chain_cols = existing_cols & chain_col_names

                if not has_meta and present_chain_cols:
                    raise AuditMigrationError(
                        "Inconsistent audit metadata: chain columns exist on security_events without audit_stream_meta."
                    )

                if has_meta:
                    if present_chain_cols != chain_col_names:
                        raise AuditMigrationError(
                            "Inconsistent audit schema: audit_stream_meta exists with incomplete security_events chain columns."
                        )
                    meta = conn.execute("SELECT * FROM audit_stream_meta WHERE id = 1;").fetchone()
                    if meta is None:
                        raise AuditMigrationError("Missing row id=1 in audit_stream_meta.")
                    validate_stream_id(meta["stream_id"])
                    validate_sha256_hex(meta["chain_head_hash"], "chain_head_hash")
                    validate_sha256_hex(meta["legacy_snapshot_digest"], "legacy_snapshot_digest")
                    baseline_count = conn.execute(
                        "SELECT COUNT(*) FROM security_events WHERE event_type = 'AUDIT_MIGRATION_BASELINE';"
                    ).fetchone()[0]
                    if baseline_count != 1:
                        raise AuditMigrationError(
                            f"Expected exactly 1 AUDIT_MIGRATION_BASELINE event, found {baseline_count}."
                        )
                    self._create_anchor_table(conn)
                    conn.execute("COMMIT;")
                    return

                # Legacy DB migration (has security_events, no audit_stream_meta, no chain columns)
                for col_name, col_type in self._CHAIN_COLUMNS:
                    conn.execute(f"ALTER TABLE security_events ADD COLUMN {col_name} {col_type};")

                self._create_base_tables(conn)
                stream_id = uuid.uuid4().hex
                conn.execute(
                    "UPDATE security_events SET stream_id = ?, integrity_scope = 'LEGACY_UNPROTECTED';",
                    (stream_id,),
                )

                def _iter_legacy_rows():
                    cur = conn.execute(
                        """
                        SELECT id, event_id, timestamp, event_type, model_id, model_version,
                               verification_status, prediction, inference_latency_ms,
                               verification_latency_ms, status, details_json
                        FROM security_events
                        ORDER BY id ASC;
                        """
                    )
                    while True:
                        batch = cur.fetchmany(500)
                        if not batch:
                            break
                        for r in batch:
                            yield r

                legacy_digest, legacy_count, legacy_max_id = compute_legacy_snapshot_digest(
                    _iter_legacy_rows()
                )
                now_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
                conn.execute(
                    """
                    INSERT INTO audit_stream_meta (
                        id, stream_id, schema_version, genesis_hash,
                        chain_head_sequence, chain_head_hash,
                        legacy_row_count, legacy_max_id, legacy_snapshot_digest, migrated_at
                    ) VALUES (1, ?, ?, ?, 0, ?, ?, ?, ?, ?);
                    """,
                    (
                        stream_id,
                        AUDIT_SCHEMA_VERSION,
                        GENESIS_HASH,
                        GENESIS_HASH,
                        legacy_count,
                        legacy_max_id,
                        legacy_digest,
                        now_ts,
                    ),
                )
                self._insert_baseline_in_tx(
                    conn=conn,
                    stream_id=stream_id,
                    legacy_count=legacy_count,
                    legacy_max_id=legacy_max_id,
                    legacy_digest=legacy_digest,
                    migrated_at=now_ts,
                )
                conn.execute("COMMIT;")
            except Exception as exc:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                if isinstance(exc, AuditMigrationError):
                    raise
                raise AuditMigrationError(f"Audit database migration failed: {exc}") from exc
            finally:
                conn.close()

    def _insert_baseline_in_tx(
        self,
        *,
        conn: sqlite3.Connection,
        stream_id: str,
        legacy_count: int,
        legacy_max_id: int,
        legacy_digest: str,
        migrated_at: str,
    ) -> None:
        details = {
            "legacy_row_count": legacy_count,
            "legacy_max_id": legacy_max_id,
            "legacy_snapshot_digest": legacy_digest,
            "snapshot_schema_version": LEGACY_SNAPSHOT_SCHEMA_VERSION,
            "migration_timestamp": migrated_at,
            "integrity_disclosure": (
                "Pre-migration legacy records are preserved as LEGACY_UNPROTECTED. "
                "This commitment records migration-time state only; independent protection "
                "requires subsequent blockchain anchoring."
            ),
        }
        self._append_events_in_tx(
            conn=conn,
            events=[
                {
                    "event_type": "AUDIT_MIGRATION_BASELINE",
                    "status": "SUCCESS",
                    "model_id": None,
                    "model_version": None,
                    "verification_status": None,
                    "prediction": None,
                    "inference_latency_ms": None,
                    "verification_latency_ms": None,
                    "details": details,
                    "timestamp": migrated_at,
                }
            ],
            expected_stream_id=stream_id,
        )

    def _append_events_in_tx(
        self,
        *,
        conn: sqlite3.Connection,
        events: Sequence[Dict[str, Any]],
        expected_stream_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        meta = conn.execute("SELECT * FROM audit_stream_meta WHERE id = 1;").fetchone()
        if meta is None:
            raise AuditWriteError("AUDIT_WRITE_FAILED: Missing audit_stream_meta row.")

        stream_id = validate_stream_id(meta["stream_id"])
        if expected_stream_id is not None and stream_id != expected_stream_id:
            raise AuditWriteError("AUDIT_WRITE_FAILED: Stream ID mismatch.")

        head_seq = int(meta["chain_head_sequence"])
        head_hash = validate_sha256_hex(meta["chain_head_hash"], "chain_head_hash")

        chained_stats = conn.execute(
            """
            SELECT COUNT(*) AS cnt, COALESCE(MAX(sequence), 0) AS max_seq
            FROM security_events
            WHERE integrity_scope = 'CHAINED';
            """
        ).fetchone()
        if int(chained_stats["max_seq"]) != head_seq or int(chained_stats["cnt"]) != head_seq:
            raise AuditWriteError(
                f"AUDIT_WRITE_FAILED: Chain head inconsistency (meta={head_seq}, max_seq={chained_stats['max_seq']}, cnt={chained_stats['cnt']})."
            )
        if head_seq > 0:
            head_row = conn.execute(
                "SELECT entry_hash FROM security_events WHERE stream_id = ? AND sequence = ?;",
                (stream_id, head_seq),
            ).fetchone()
            if head_row is None or head_row["entry_hash"] != head_hash:
                raise AuditWriteError("AUDIT_WRITE_FAILED: Stored chain_head_hash does not match head row.")

        appended: List[Dict[str, Any]] = []
        for item in events:
            event_id = item.get("event_id") or str(uuid.uuid4())
            timestamp = item.get("timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat()
            event_type = item["event_type"]
            status = item["status"]
            model_id = item.get("model_id")
            model_version = item.get("model_version")
            verification_status = item.get("verification_status")
            prediction = item.get("prediction")
            inference_latency_ms = item.get("inference_latency_ms")
            verification_latency_ms = item.get("verification_latency_ms")
            raw_details = item.get("details")
            clean_details = {} if raw_details is None else raw_details
            if not isinstance(clean_details, dict):
                raise AuditSerializationError("details must be a dictionary.")

            details_json = json.dumps(
                clean_details,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            normalized_details = parse_details_json_strict(details_json)

            next_seq = head_seq + 1
            prev_hash = head_hash

            cur = conn.execute(
                """
                INSERT INTO security_events (
                    event_id, timestamp, event_type, model_id, model_version,
                    verification_status, prediction, inference_latency_ms,
                    verification_latency_ms, status, details_json,
                    stream_id, schema_version, sequence, previous_hash, entry_hash, integrity_scope
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '__PENDING__', 'CHAINED');
                """,
                (
                    event_id,
                    timestamp,
                    event_type,
                    model_id,
                    model_version,
                    verification_status,
                    prediction,
                    inference_latency_ms,
                    verification_latency_ms,
                    status,
                    details_json,
                    stream_id,
                    AUDIT_SCHEMA_VERSION,
                    next_seq,
                    prev_hash,
                ),
            )
            row_id = int(cur.lastrowid)

            _, entry_hash = compute_event_commitment(
                schema_version=AUDIT_SCHEMA_VERSION,
                stream_id=stream_id,
                sequence=next_seq,
                row_id=row_id,
                event_id=event_id,
                timestamp=timestamp,
                event_type=event_type,
                status=status,
                model_id=model_id,
                model_version=model_version,
                verification_status=verification_status,
                prediction=prediction,
                inference_latency_ms=inference_latency_ms,
                verification_latency_ms=verification_latency_ms,
                details=normalized_details,
                previous_hash=prev_hash,
            )
            conn.execute(
                "UPDATE security_events SET entry_hash = ? WHERE id = ?;",
                (entry_hash, row_id),
            )

            head_seq = next_seq
            head_hash = entry_hash
            appended.append(
                {
                    "id": row_id,
                    "event_id": event_id,
                    "timestamp": timestamp,
                    "event_type": event_type,
                    "model_id": model_id,
                    "model_version": model_version,
                    "verification_status": verification_status,
                    "prediction": prediction,
                    "inference_latency_ms": inference_latency_ms,
                    "verification_latency_ms": verification_latency_ms,
                    "status": status,
                    "details": normalized_details,
                    "stream_id": stream_id,
                    "schema_version": AUDIT_SCHEMA_VERSION,
                    "sequence": next_seq,
                    "previous_hash": prev_hash,
                    "entry_hash": entry_hash,
                    "integrity_scope": "CHAINED",
                }
            )

        conn.execute(
            "UPDATE audit_stream_meta SET chain_head_sequence = ?, chain_head_hash = ? WHERE id = 1;",
            (head_seq, head_hash),
        )
        return appended

    def log_events_batch(self, events: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Atomically append multiple related chained audit events in one transaction."""
        if not events:
            return []
        with self._write_lock:
            conn = self._get_connection(manual_tx=True)
            try:
                conn.execute("BEGIN IMMEDIATE;")
                appended = self._append_events_in_tx(conn=conn, events=events)
                conn.execute("COMMIT;")
                return appended
            except Exception as exc:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                if isinstance(exc, AuditWriteError):
                    raise
                raise AuditWriteError(f"AUDIT_WRITE_FAILED: {exc}") from exc
            finally:
                conn.close()

    def log_event(
        self,
        event_type: str,
        status: str,
        model_id: Optional[str] = None,
        model_version: Optional[str] = None,
        verification_status: Optional[str] = None,
        prediction: Optional[str] = None,
        inference_latency_ms: Optional[float] = None,
        verification_latency_ms: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Record a single chained security event atomically in the local audit store."""
        res = self.log_events_batch(
            [
                {
                    "event_type": event_type,
                    "status": status,
                    "model_id": model_id,
                    "model_version": model_version,
                    "verification_status": verification_status,
                    "prediction": prediction,
                    "inference_latency_ms": inference_latency_ms,
                    "verification_latency_ms": verification_latency_ms,
                    "details": details,
                }
            ]
        )
        return res[0]

    def verify_local_integrity(self) -> Dict[str, Any]:
        """Independently recompute legacy snapshot digest and local SHA-256 hash chain."""
        mismatches: List[str] = []
        conn = self._get_connection(manual_tx=True)
        try:
            conn.execute("BEGIN DEFERRED;")
            meta = conn.execute("SELECT * FROM audit_stream_meta WHERE id = 1;").fetchone()
            if meta is None:
                return {
                    "status": "VERIFICATION_ERROR",
                    "anchoring_status": "UNANCHORED_HISTORY",
                    "legacy_snapshot_status": "VERIFICATION_ERROR",
                    "verified_through_sequence": 0,
                    "mismatches": ["Missing audit_stream_meta row."],
                }

            stream_id = validate_stream_id(meta["stream_id"])
            expected_head_seq = int(meta["chain_head_sequence"])
            expected_head_hash = validate_sha256_hex(meta["chain_head_hash"], "chain_head_hash")
            expected_legacy_count = int(meta["legacy_row_count"])
            expected_legacy_max_id = int(meta["legacy_max_id"])
            expected_legacy_digest = validate_sha256_hex(
                meta["legacy_snapshot_digest"], "legacy_snapshot_digest"
            )

            # 1. Verify legacy snapshot commitment
            def _iter_legacy():
                cur = conn.execute(
                    """
                    SELECT id, event_id, timestamp, event_type, model_id, model_version,
                           verification_status, prediction, inference_latency_ms,
                           verification_latency_ms, status, details_json
                    FROM security_events
                    WHERE integrity_scope = 'LEGACY_UNPROTECTED'
                    ORDER BY id ASC;
                    """
                )
                while True:
                    batch = cur.fetchmany(500)
                    if not batch:
                        break
                    for r in batch:
                        yield r

            actual_legacy_digest, actual_legacy_count, actual_legacy_max_id = (
                compute_legacy_snapshot_digest(_iter_legacy())
            )
            legacy_match = (
                actual_legacy_digest == expected_legacy_digest
                and actual_legacy_count == expected_legacy_count
                and actual_legacy_max_id == expected_legacy_max_id
            )
            if not legacy_match:
                mismatches.append(
                    f"Legacy snapshot mismatch: expected ({expected_legacy_count}, max_id={expected_legacy_max_id}, {expected_legacy_digest[:12]}...), "
                    f"observed ({actual_legacy_count}, max_id={actual_legacy_max_id}, {actual_legacy_digest[:12]}...)."
                )

            # 2. Detect unexpected unchained / invalid scope rows
            bad_scope_cnt = conn.execute(
                """
                SELECT COUNT(*) FROM security_events
                WHERE integrity_scope IS NULL
                   OR integrity_scope NOT IN ('LEGACY_UNPROTECTED', 'CHAINED')
                   OR (integrity_scope = 'CHAINED' AND sequence IS NULL)
                   OR (integrity_scope = 'LEGACY_UNPROTECTED' AND sequence IS NOT NULL);
                """
            ).fetchone()[0]
            if bad_scope_cnt > 0:
                mismatches.append(f"Found {bad_scope_cnt} row(s) with invalid integrity_scope or sequence state.")

            # 3. Verify exactly one baseline event
            baselines = conn.execute(
                "SELECT sequence, details_json FROM security_events WHERE event_type = 'AUDIT_MIGRATION_BASELINE';"
            ).fetchall()
            if len(baselines) != 1 or baselines[0]["sequence"] != 1:
                mismatches.append(
                    f"Invalid AUDIT_MIGRATION_BASELINE count/sequence: count={len(baselines)}."
                )

            # 4. Walk chained rows in sequence order and recompute entry hashes
            expected_seq = 1
            expected_prev = GENESIS_HASH
            verified_through = 0
            last_hash = GENESIS_HASH

            cur = conn.execute(
                """
                SELECT id, event_id, timestamp, event_type, model_id, model_version,
                       verification_status, prediction, inference_latency_ms,
                       verification_latency_ms, status, details_json,
                       stream_id, schema_version, sequence, previous_hash, entry_hash
                FROM security_events
                WHERE integrity_scope = 'CHAINED'
                ORDER BY sequence ASC, id ASC;
                """
            )
            while True:
                batch = cur.fetchmany(500)
                if not batch:
                    break
                for r in batch:
                    seq = r["sequence"]
                    if seq != expected_seq:
                        mismatches.append(f"Sequence discontinuity at row id={r['id']}: expected {expected_seq}, got {seq}.")
                        break
                    if r["stream_id"] != stream_id:
                        mismatches.append(f"Stream ID mismatch at sequence={seq}.")
                        break
                    if r["previous_hash"] != expected_prev:
                        mismatches.append(f"Previous hash mismatch at sequence={seq}.")
                        break
                    try:
                        parsed_details = parse_details_json_strict(r["details_json"])
                        _, recomputed_hash = compute_event_commitment(
                            schema_version=int(r["schema_version"]),
                            stream_id=r["stream_id"],
                            sequence=int(seq),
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
                            details=parsed_details,
                            previous_hash=r["previous_hash"],
                        )
                    except Exception as ser_exc:
                        mismatches.append(f"Serialization/hash error at sequence={seq}: {ser_exc}")
                        break

                    if r["entry_hash"] != recomputed_hash:
                        mismatches.append(f"Entry hash mismatch at sequence={seq} (row id={r['id']}).")
                        break

                    verified_through = seq
                    last_hash = recomputed_hash
                    expected_prev = recomputed_hash
                    expected_seq += 1
                if mismatches:
                    break

            if not mismatches and (verified_through != expected_head_seq or last_hash != expected_head_hash):
                mismatches.append(
                    f"Chain head mismatch: meta=({expected_head_seq}, {expected_head_hash[:12]}...), "
                    f"actual=({verified_through}, {last_hash[:12]}...)."
                )

            conn.execute("COMMIT;")
            return {
                "status": "LOCAL_CHAIN_VALID" if not mismatches else "LOCAL_CHAIN_INVALID",
                "anchoring_status": "UNANCHORED_HISTORY",
                "legacy_snapshot_status": "LEGACY_SNAPSHOT_MATCH" if legacy_match else "LEGACY_SNAPSHOT_MISMATCH",
                "stream_id": stream_id,
                "verified_through_sequence": verified_through,
                "chain_head_sequence": expected_head_seq,
                "chain_head_hash": expected_head_hash,
                "legacy_row_count": actual_legacy_count,
                "legacy_max_id": actual_legacy_max_id,
                "legacy_snapshot_digest": actual_legacy_digest,
                "mismatches": mismatches,
            }
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            return {
                "status": "VERIFICATION_ERROR",
                "anchoring_status": "UNANCHORED_HISTORY",
                "legacy_snapshot_status": "VERIFICATION_ERROR",
                "verified_through_sequence": 0,
                "mismatches": [f"Verification execution error: {exc}"],
            }
        finally:
            conn.close()

    def get_stream_metadata(self) -> Optional[Dict[str, Any]]:
        """Read persistent audit stream metadata."""
        conn = self._get_connection()
        try:
            row = conn.execute("SELECT * FROM audit_stream_meta WHERE id = 1;").fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def get_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single audit event by unique UUID."""
        conn = self._get_connection()
        try:
            cursor = conn.execute(
                """
                SELECT id, event_id, timestamp, event_type, model_id, model_version,
                       verification_status, prediction, inference_latency_ms,
                       verification_latency_ms, status, details_json,
                       stream_id, schema_version, sequence, previous_hash, entry_hash, integrity_scope
                FROM security_events
                WHERE event_id = ?;
                """,
                (event_id,),
            )
            row = cursor.fetchone()
            return None if row is None else self._row_to_dict(row)
        finally:
            conn.close()

    def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        event_type: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Retrieve paginated security events, ordered newest first."""
        limit = max(1, min(limit, 500))
        offset = max(0, offset)

        conn = self._get_connection()
        try:
            if event_type:
                count_cursor = conn.execute(
                    "SELECT COUNT(*) FROM security_events WHERE event_type = ?;",
                    (event_type,),
                )
                total = count_cursor.fetchone()[0]

                rows_cursor = conn.execute(
                    """
                    SELECT id, event_id, timestamp, event_type, model_id, model_version,
                           verification_status, prediction, inference_latency_ms,
                           verification_latency_ms, status, details_json,
                           stream_id, schema_version, sequence, previous_hash, entry_hash, integrity_scope
                    FROM security_events
                    WHERE event_type = ?
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?;
                    """,
                    (event_type, limit, offset),
                )
            else:
                count_cursor = conn.execute("SELECT COUNT(*) FROM security_events;")
                total = count_cursor.fetchone()[0]

                rows_cursor = conn.execute(
                    """
                    SELECT id, event_id, timestamp, event_type, model_id, model_version,
                           verification_status, prediction, inference_latency_ms,
                           verification_latency_ms, status, details_json,
                           stream_id, schema_version, sequence, previous_hash, entry_hash, integrity_scope
                    FROM security_events
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?;
                    """,
                    (limit, offset),
                )

            rows = rows_cursor.fetchall()
        finally:
            conn.close()

        events = [self._row_to_dict(r) for r in rows]
        return events, total

    _ATTACK_CATEGORIES = frozenset({
        "fuzzers",
        "analysis",
        "backdoors",
        "backdoor",
        "dos",
        "exploits",
        "generic",
        "reconnaissance",
        "shellcode",
        "worms",
    })

    @classmethod
    def _classify_prediction_row(cls, prediction: Optional[str], details_json: Optional[str]) -> str:
        """Classify a PREDICTION audit row into 'attack', 'benign', or 'other'."""
        details: Dict[str, Any] = {}
        if details_json:
            try:
                parsed = json.loads(details_json)
                if isinstance(parsed, dict):
                    details = parsed
            except Exception:
                details = {}

        s1_pred = str(details.get("stage1_prediction") or "").strip().lower()
        if s1_pred == "attack":
            return "attack"
        if s1_pred in ("benign", "normal"):
            return "benign"

        for key in ("stage1_code", "prediction_code"):
            val = details.get(key)
            if val in (1, "1"):
                return "attack"
            if val in (0, "0"):
                return "benign"

        d_pred = str(details.get("prediction") or "").strip().lower()
        if d_pred == "attack" or d_pred in cls._ATTACK_CATEGORIES:
            return "attack"
        if d_pred in ("benign", "normal"):
            return "benign"

        if details.get("stage2_invoked") is True:
            return "attack"

        top_pred = str(prediction or "").strip().lower()
        if top_pred in ("attack", "1") or top_pred in cls._ATTACK_CATEGORIES:
            return "attack"
        if top_pred in ("benign", "normal", "0"):
            return "benign"

        f_pred = str(details.get("final_prediction") or "").strip().lower()
        if f_pred == "attack" or f_pred in cls._ATTACK_CATEGORIES:
            return "attack"
        if f_pred in ("benign", "normal"):
            return "benign"

        return "other"

    def get_summary(self) -> Dict[str, Any]:
        """Compute full-history operational summary statistics in a single read-only snapshot."""
        benign_predictions = 0
        attack_predictions = 0
        other_predictions = 0
        total_verifications = 0
        successful_verifications = 0
        failed_verifications = 0

        conn = self._get_connection()
        try:
            with conn:
                total_events = int(
                    conn.execute("SELECT COUNT(*) FROM security_events;").fetchone()[0]
                )

                pred_cursor = conn.execute(
                    "SELECT prediction, details_json FROM security_events WHERE event_type = 'PREDICTION';"
                )
                while True:
                    batch = pred_cursor.fetchmany(500)
                    if not batch:
                        break
                    for row in batch:
                        verdict = self._classify_prediction_row(row["prediction"], row["details_json"])
                        if verdict == "attack":
                            attack_predictions += 1
                        elif verdict == "benign":
                            benign_predictions += 1
                        else:
                            other_predictions += 1

                verif_cursor = conn.execute(
                    """
                    SELECT event_type, verification_status, status
                    FROM security_events
                    WHERE event_type IN ('MODEL_VERIFICATION', 'MODEL_VERIFICATION_FAILURE');
                    """
                )
                while True:
                    batch = verif_cursor.fetchmany(500)
                    if not batch:
                        break
                    for row in batch:
                        total_verifications += 1
                        ev_type = str(row["event_type"] or "").upper()
                        v_status = str(row["verification_status"] or "").upper()
                        ev_status = str(row["status"] or "").upper()
                        is_success = (
                            (ev_type == "MODEL_VERIFICATION" and v_status == "VERIFIED")
                            or (ev_status == "SUCCESS" and v_status == "VERIFIED")
                            or (v_status == "VERIFIED" and ev_status != "FAILURE")
                        )
                        if is_success:
                            successful_verifications += 1
                        else:
                            failed_verifications += 1
        finally:
            conn.close()

        return {
            "total_events": total_events,
            "total_predictions": benign_predictions + attack_predictions + other_predictions,
            "benign_predictions": benign_predictions,
            "attack_predictions": attack_predictions,
            "other_predictions": other_predictions,
            "total_verifications": total_verifications,
            "successful_verifications": successful_verifications,
            "failed_verifications": failed_verifications,
            "summary_scope": "complete_audit_history",
        }

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        details: Any = {}
        if row["details_json"]:
            try:
                details = json.loads(row["details_json"])
            except Exception:
                details = {"raw": row["details_json"]}

        return {
            "event_id": row["event_id"],
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "model_id": row["model_id"],
            "model_version": row["model_version"],
            "verification_status": row["verification_status"],
            "prediction": row["prediction"],
            "inference_latency_ms": row["inference_latency_ms"],
            "verification_latency_ms": row["verification_latency_ms"],
            "status": row["status"],
            "details": details,
            "stream_id": row["stream_id"],
            "schema_version": row["schema_version"],
            "sequence": row["sequence"],
            "previous_hash": row["previous_hash"],
            "entry_hash": row["entry_hash"],
            "integrity_scope": row["integrity_scope"],
        }

    # ------------------------------------------------------------------
    # Phase 7E.4: Consistent Verification Snapshot & Anchor Lifecycle
    # ------------------------------------------------------------------

    def get_integrity_verification_snapshot(self) -> Dict[str, Any]:
        """Obtain a consistent BEGIN DEFERRED snapshot with recomputed sequence->hash mapping."""
        mismatches: List[str] = []
        sequence_hashes: Dict[int, str] = {}
        conn = self._get_connection(manual_tx=True)
        try:
            conn.execute("BEGIN DEFERRED;")
            meta = conn.execute("SELECT * FROM audit_stream_meta WHERE id = 1;").fetchone()
            if meta is None:
                return {
                    "local_chain_status": "VERIFICATION_ERROR",
                    "legacy_snapshot_status": "VERIFICATION_ERROR",
                    "stream_id": None,
                    "schema_version": AUDIT_SCHEMA_VERSION,
                    "total_event_count": 0,
                    "legacy_record_count": 0,
                    "chained_record_count": 0,
                    "verified_through_sequence": 0,
                    "local_head_sequence": 0,
                    "local_head_hash": GENESIS_HASH,
                    "legacy_max_id": 0,
                    "legacy_snapshot_digest": GENESIS_HASH,
                    "sequence_hashes": {},
                    "mismatches": ["Missing audit_stream_meta row."],
                }

            stream_id = validate_stream_id(meta["stream_id"])
            schema_version = int(meta["schema_version"])
            expected_head_seq = int(meta["chain_head_sequence"])
            expected_head_hash = validate_sha256_hex(meta["chain_head_hash"], "chain_head_hash")
            expected_legacy_count = int(meta["legacy_row_count"])
            expected_legacy_max_id = int(meta["legacy_max_id"])
            expected_legacy_digest = validate_sha256_hex(
                meta["legacy_snapshot_digest"], "legacy_snapshot_digest"
            )

            def _iter_legacy():
                cur = conn.execute(
                    """
                    SELECT id, event_id, timestamp, event_type, model_id, model_version,
                           verification_status, prediction, inference_latency_ms,
                           verification_latency_ms, status, details_json
                    FROM security_events
                    WHERE integrity_scope = 'LEGACY_UNPROTECTED'
                    ORDER BY id ASC;
                    """
                )
                while True:
                    batch = cur.fetchmany(500)
                    if not batch:
                        break
                    for r in batch:
                        yield r

            actual_legacy_digest, actual_legacy_count, actual_legacy_max_id = (
                compute_legacy_snapshot_digest(_iter_legacy())
            )
            legacy_match = (
                actual_legacy_digest == expected_legacy_digest
                and actual_legacy_count == expected_legacy_count
                and actual_legacy_max_id == expected_legacy_max_id
            )
            if not legacy_match:
                mismatches.append(
                    f"Legacy snapshot mismatch: expected ({expected_legacy_count}, max_id={expected_legacy_max_id}, {expected_legacy_digest[:12]}...), "
                    f"observed ({actual_legacy_count}, max_id={actual_legacy_max_id}, {actual_legacy_digest[:12]}...)."
                )

            bad_scope_cnt = conn.execute(
                """
                SELECT COUNT(*) FROM security_events
                WHERE integrity_scope IS NULL
                   OR integrity_scope NOT IN ('LEGACY_UNPROTECTED', 'CHAINED')
                   OR (integrity_scope = 'CHAINED' AND sequence IS NULL)
                   OR (integrity_scope = 'LEGACY_UNPROTECTED' AND sequence IS NOT NULL);
                """
            ).fetchone()[0]
            if bad_scope_cnt > 0:
                mismatches.append(f"Found {bad_scope_cnt} row(s) with invalid integrity_scope or sequence state.")

            baselines = conn.execute(
                "SELECT sequence FROM security_events WHERE event_type = 'AUDIT_MIGRATION_BASELINE';"
            ).fetchall()
            if len(baselines) != 1 or baselines[0]["sequence"] != 1:
                mismatches.append(f"Invalid AUDIT_MIGRATION_BASELINE count/sequence: count={len(baselines)}.")

            expected_seq = 1
            expected_prev = GENESIS_HASH
            verified_through = 0
            last_hash = GENESIS_HASH
            chained_count = 0

            cur = conn.execute(
                """
                SELECT id, event_id, timestamp, event_type, model_id, model_version,
                       verification_status, prediction, inference_latency_ms,
                       verification_latency_ms, status, details_json,
                       stream_id, schema_version, sequence, previous_hash, entry_hash
                FROM security_events
                WHERE integrity_scope = 'CHAINED'
                ORDER BY sequence ASC, id ASC;
                """
            )
            while True:
                batch = cur.fetchmany(500)
                if not batch:
                    break
                for r in batch:
                    chained_count += 1
                    seq = r["sequence"]
                    if seq != expected_seq:
                        mismatches.append(f"Sequence discontinuity at row id={r['id']}: expected {expected_seq}, got {seq}.")
                        break
                    if r["stream_id"] != stream_id:
                        mismatches.append(f"Stream ID mismatch at sequence={seq}.")
                        break
                    if r["previous_hash"] != expected_prev:
                        mismatches.append(f"Previous hash mismatch at sequence={seq}.")
                        break
                    try:
                        parsed_details = parse_details_json_strict(r["details_json"])
                        _, recomputed_hash = compute_event_commitment(
                            schema_version=int(r["schema_version"]),
                            stream_id=r["stream_id"],
                            sequence=int(seq),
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
                            details=parsed_details,
                            previous_hash=r["previous_hash"],
                        )
                    except Exception as ser_exc:
                        mismatches.append(f"Serialization/hash error at sequence={seq}: {ser_exc}")
                        break

                    if r["entry_hash"] != recomputed_hash:
                        mismatches.append(f"Entry hash mismatch at sequence={seq} (row id={r['id']}).")
                        break

                    sequence_hashes[int(seq)] = recomputed_hash
                    verified_through = int(seq)
                    last_hash = recomputed_hash
                    expected_prev = recomputed_hash
                    expected_seq += 1
                if mismatches:
                    break

            if not mismatches and (verified_through != expected_head_seq or last_hash != expected_head_hash):
                mismatches.append(
                    f"Chain head mismatch: meta=({expected_head_seq}, {expected_head_hash[:12]}...), "
                    f"actual=({verified_through}, {last_hash[:12]}...)."
                )

            total_count = int(conn.execute("SELECT COUNT(*) FROM security_events;").fetchone()[0])
            conn.execute("COMMIT;")
            return {
                "local_chain_status": "LOCAL_CHAIN_VALID" if not mismatches else "LOCAL_CHAIN_INVALID",
                "legacy_snapshot_status": "LEGACY_SNAPSHOT_MATCH" if legacy_match else "LEGACY_SNAPSHOT_MISMATCH",
                "stream_id": stream_id,
                "schema_version": schema_version,
                "total_event_count": total_count,
                "legacy_record_count": actual_legacy_count,
                "chained_record_count": chained_count,
                "verified_through_sequence": verified_through,
                "local_head_sequence": expected_head_seq,
                "local_head_hash": expected_head_hash,
                "legacy_max_id": actual_legacy_max_id,
                "legacy_snapshot_digest": actual_legacy_digest,
                "sequence_hashes": sequence_hashes,
                "mismatches": mismatches,
            }
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            return {
                "local_chain_status": "VERIFICATION_ERROR",
                "legacy_snapshot_status": "VERIFICATION_ERROR",
                "stream_id": None,
                "schema_version": AUDIT_SCHEMA_VERSION,
                "total_event_count": 0,
                "legacy_record_count": 0,
                "chained_record_count": 0,
                "verified_through_sequence": 0,
                "local_head_sequence": 0,
                "local_head_hash": GENESIS_HASH,
                "legacy_max_id": 0,
                "legacy_snapshot_digest": GENESIS_HASH,
                "sequence_hashes": {},
                "mismatches": [f"Verification execution error: {exc}"],
            }
        finally:
            conn.close()

    def create_prepared_anchor(
        self,
        *,
        local_anchor_id: str,
        stream_id: str,
        stream_key: str,
        contract_address: str,
        chain_id: int,
        deployment_context_id: str,
        expected_anchor_index: int,
        committed_sequence: int,
        chain_head_hash: str,
        previous_anchor_hash: str,
        schema_version: int,
    ) -> Dict[str, Any]:
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._write_lock:
            conn = self._get_connection(manual_tx=True)
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO audit_anchors (
                        local_anchor_id, stream_id, stream_key, contract_address, chain_id,
                        deployment_context_id, expected_anchor_index, committed_sequence,
                        chain_head_hash, previous_anchor_hash, schema_version,
                        transaction_status, created_at, last_checked_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PREPARED', ?, ?);
                    """,
                    (
                        local_anchor_id, stream_id, stream_key, contract_address, int(chain_id),
                        deployment_context_id, int(expected_anchor_index), int(committed_sequence),
                        chain_head_hash, previous_anchor_hash, int(schema_version),
                        now, now,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM audit_anchors WHERE local_anchor_id = ?;",
                    (local_anchor_id,),
                ).fetchone()
                conn.execute("COMMIT;")
                return dict(row)
            except Exception as exc:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise AuditWriteError(f"AUDIT_WRITE_FAILED: Failed to create PREPARED anchor: {exc}") from exc
            finally:
                conn.close()

    def update_anchor_lifecycle(self, local_anchor_id: str, **fields: Any) -> Dict[str, Any]:
        allowed = {
            "transaction_hash", "transaction_status", "block_number", "block_hash",
            "anchored_at", "submitted_at", "confirmed_at", "last_checked_at",
            "error_code", "error_details", "expected_anchor_index",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        updates.setdefault("last_checked_at", datetime.datetime.now(datetime.timezone.utc).isoformat())
        set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
        params = list(updates.values()) + [local_anchor_id]
        with self._write_lock:
            conn = self._get_connection(manual_tx=True)
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    f"UPDATE audit_anchors SET {set_clause} WHERE local_anchor_id = ?;",
                    params,
                )
                row = conn.execute(
                    "SELECT * FROM audit_anchors WHERE local_anchor_id = ?;",
                    (local_anchor_id,),
                ).fetchone()
                conn.execute("COMMIT;")
                if row is None:
                    raise AuditWriteError(f"AUDIT_WRITE_FAILED: Unknown local_anchor_id {local_anchor_id}")
                return dict(row)
            except AuditWriteError:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            except Exception as exc:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise AuditWriteError(f"AUDIT_WRITE_FAILED: Failed to update anchor lifecycle: {exc}") from exc
            finally:
                conn.close()

    def list_anchors(
        self, limit: int = 50, offset: int = 0, status_filter: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], int]:
        conn = self._get_connection()
        try:
            where = ""
            params: List[Any] = []
            if status_filter:
                where = "WHERE transaction_status = ?"
                params.append(status_filter)
            total = int(conn.execute(f"SELECT COUNT(*) FROM audit_anchors {where};", params).fetchone()[0])
            rows = conn.execute(
                f"SELECT * FROM audit_anchors {where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?;",
                (*params, limit, offset),
            ).fetchall()
            return [dict(r) for r in rows], total
        finally:
            conn.close()

    def get_anchor_record(self, local_anchor_id: str) -> Optional[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM audit_anchors WHERE local_anchor_id = ?;",
                (local_anchor_id,),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def get_unresolved_anchors(self) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            rows = conn.execute(
                """
                SELECT * FROM audit_anchors
                WHERE transaction_status IN ('PREPARED', 'SUBMITTED', 'CONFIRMATION_UNCERTAIN')
                ORDER BY created_at ASC, rowid ASC;
                """
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_latest_confirmed_anchor(self) -> Optional[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            row = conn.execute(
                """
                SELECT * FROM audit_anchors
                WHERE transaction_status = 'CONFIRMED'
                ORDER BY expected_anchor_index DESC, committed_sequence DESC LIMIT 1;
                """
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()
