"""Global pytest test database isolation safeguards.

Prevents any test (existing or future) from opening, migrating, or writing
the operational SQLite audit database (`backend/data/audit.db`).
"""

from __future__ import annotations

import functools
import sqlite3
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest

from backend.config import settings
from backend.main import create_app as _real_create_app
from backend.services.audit_integrity_service import TrustReferenceManager
from backend.services.audit_service import AuditService

_OPERATIONAL_AUDIT_DB = (settings.PROJECT_ROOT / "backend" / "data" / "audit.db").resolve()
_OPERATIONAL_TRUST_CONTEXT = (settings.PROJECT_ROOT / "blockchain" / "deployment" / "audit_trust_context.json").resolve()
_OPERATIONAL_AUDIT_DEPLOYMENT = (settings.PROJECT_ROOT / "blockchain" / "deployment" / "audit_anchor_deployment.json").resolve()


def _resolve_sqlite_target(database: object) -> Path | None:
    """Resolve a sqlite3 target path or file:// URI to an absolute Path, or None for :memory:."""
    if not isinstance(database, (str, Path)):
        return None
    raw = str(database)
    if not raw or raw == ":memory:" or raw.startswith("file::memory:"):
        return None
    if raw.startswith("file:"):
        parsed = urlparse(raw)
        path_part = unquote(parsed.path)
        if len(path_part) >= 3 and path_part[0] == "/" and path_part[2] == ":":
            path_part = path_part[1:]
        return Path(path_part).resolve()
    return Path(raw).resolve()


def _assert_not_operational_db(target: Path | None, caller: str) -> None:
    if target is not None and target == _OPERATIONAL_AUDIT_DB:
        raise RuntimeError(
            f"TEST_DB_ISOLATION_VIOLATION: {caller} attempted to access operational "
            f"database {_OPERATIONAL_AUDIT_DB}. Pass an isolated tmp_path audit_db_path."
        )


@pytest.fixture(scope="session", autouse=True)
def enforce_test_audit_db_isolation():
    """Fail immediately if any test attempts to target backend/data/audit.db."""
    orig_audit_init = AuditService.__init__
    orig_sqlite_connect = sqlite3.connect
    orig_trust_init = TrustReferenceManager.__init__

    import backend.main as backend_main

    @functools.wraps(orig_trust_init)
    def guarded_trust_init(self, trust_context_path, *args, **kwargs):
        resolved = Path(trust_context_path).resolve()
        if resolved == _OPERATIONAL_TRUST_CONTEXT:
            raise RuntimeError(
                f"TEST_TRUST_ISOLATION_VIOLATION: TrustReferenceManager attempted to access operational "
                f"trust reference {_OPERATIONAL_TRUST_CONTEXT}."
            )
        return orig_trust_init(self, trust_context_path, *args, **kwargs)

    @functools.wraps(orig_audit_init)
    def guarded_audit_init(self, db_path=None, *args, **kwargs):
        effective = Path(db_path).resolve() if db_path is not None else Path(settings.AUDIT_DB_PATH).resolve()
        _assert_not_operational_db(effective, "AuditService.__init__")
        return orig_audit_init(self, db_path=db_path, *args, **kwargs)

    @functools.wraps(_real_create_app)
    def guarded_create_app(*args, **kwargs):
        audit_db_path = kwargs.get("audit_db_path")
        effective = (
            Path(audit_db_path).resolve()
            if audit_db_path is not None
            else Path(settings.AUDIT_DB_PATH).resolve()
        )
        _assert_not_operational_db(effective, "create_app")
        return _real_create_app(*args, **kwargs)

    @functools.wraps(orig_sqlite_connect)
    def guarded_sqlite_connect(database, *args, **kwargs):
        _assert_not_operational_db(_resolve_sqlite_target(database), "sqlite3.connect")
        return orig_sqlite_connect(database, *args, **kwargs)

    AuditService.__init__ = guarded_audit_init
    backend_main.create_app = guarded_create_app
    sqlite3.connect = guarded_sqlite_connect
    TrustReferenceManager.__init__ = guarded_trust_init
    try:
        yield
    finally:
        AuditService.__init__ = orig_audit_init
        backend_main.create_app = _real_create_app
        sqlite3.connect = orig_sqlite_connect
        TrustReferenceManager.__init__ = orig_trust_init
