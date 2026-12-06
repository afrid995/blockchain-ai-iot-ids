"""Phase 7D.15 Backend Regression Tests: Security Testing Scenarios (G01-G15)."""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.config import settings
from backend.main import create_app
from tests.test_phase7d13_security_hardening import FakeRegistryClient


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def _make_client_app(tmp_path: Path):
    s1_hash = _sha256_file(settings.MODEL_PATH)
    s2_hash = _sha256_file(settings.STAGE2_MODEL_PATH)
    fake_bc = FakeRegistryClient({
        (settings.MODEL_ID, settings.MODEL_VERSION): s1_hash,
        (settings.STAGE2_MODEL_ID, settings.STAGE2_MODEL_VERSION): s2_hash,
    })
    return create_app(blockchain_client=fake_bc, audit_db_path=str(tmp_path / "audit.db"), auto_verify=False), s1_hash, s2_hash


def test_g01_g05_g06_g07_g08_g09_g10_g11_g12_g15_all_scenarios_and_restoration(tmp_path: Path):
    app, s1_hash, s2_hash = _make_client_app(tmp_path)

    with TestClient(app) as tc:
        # G08: Unauthorized bytes must never reach joblib.load() during any negative scenario
        with patch("backend.services.model_service.joblib.load") as mock_load:
            # G01 & G15: Stage 1 replacement via /demo/model-replacement
            r1 = tc.post("/demo/model-replacement")
            assert r1.status_code == 200
            b1 = r1.json()
            assert b1["status"] == "HASH_MISMATCH"
            assert b1["verified"] is False
            assert b1["action_taken"] == "MODEL_LOAD_BLOCKED"
            assert tc.get("/model/status?target=stage1").json()["is_loaded"] is False

            # G01 via /security/test-scenario tampered_stage1
            r1b = tc.post("/security/test-scenario", json={"scenario": "tampered_stage1"})
            assert r1b.status_code == 200
            assert r1b.json()["status"] == "HASH_MISMATCH"

            # G05: Missing artifact (Stage 1)
            r_miss = tc.post("/security/test-scenario", json={"scenario": "missing_artifact"})
            assert r_miss.status_code == 200
            bm = r_miss.json()
            assert bm["status"] == "FILE_NOT_FOUND"
            assert bm["model_id"] == settings.MODEL_ID
            assert bm["local_hash"] is None
            assert bm["registered_hash"] is None

            # G06 & G15: Unregistered version
            r_unreg = tc.post("/demo/unregistered-version")
            assert r_unreg.status_code == 200
            bu = r_unreg.json()
            assert bu["status"] == "NOT_REGISTERED"
            assert bu["version"] == "v9.9.9"

            mock_load.assert_not_called()

        # G09 & G10: Restore canonical models -> both UNVERIFIED / UNLOADED
        rest = tc.post("/demo/model-replacement/reset")
        assert rest.status_code == 200
        rb = rest.json()
        assert rb["status"] == "UNVERIFIED"
        assert rb["action_taken"] == "CANONICAL_RESTORED"
        assert tc.get("/model/status?target=stage1").json()["verification_status"] == "UNVERIFIED"
        assert tc.get("/model/status?target=stage1").json()["is_loaded"] is False
        assert tc.get("/model/status?target=stage2").json()["verification_status"] == "UNVERIFIED"
        assert tc.get("/model/status?target=stage2").json()["is_loaded"] is False

        # G11: Fresh verification and loading succeed after restoration
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        assert tc.post("/model/verify?target=stage2").json()["verified"] is True
        load_res = tc.post("/model/load")
        assert load_res.status_code == 200
        assert load_res.json()["hierarchical_ready"] is True

        # G12: Audit evidence recorded
        events = tc.get("/audit/events?limit=50").json()["events"]
        ev_types = {e["event_type"] for e in events}
        assert "MODEL_REPLACEMENT_DETECTED" in ev_types
        assert "MODEL_VERIFICATION_FAILURE" in ev_types
        assert "MODEL_RESTORED" in ev_types

    # G07: Canonical hashes untouched
    assert _sha256_file(settings.MODEL_PATH) == s1_hash
    assert _sha256_file(settings.STAGE2_MODEL_PATH) == s2_hash


def test_g02_g03_g04_stage2_replacement_blocks_hierarchical_and_forbids_fallback(tmp_path: Path):
    app, s1_hash, s2_hash = _make_client_app(tmp_path)

    with TestClient(app) as tc:
        # Verify & load both models first
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        assert tc.post("/model/verify?target=stage2").json()["verified"] is True
        assert tc.post("/model/load").json()["hierarchical_ready"] is True

        # G02: Stage 2 replacement
        with patch("backend.services.model_service.joblib.load") as mock_load:
            r2 = tc.post("/security/test-scenario", json={"scenario": "tampered_stage2"})
            mock_load.assert_not_called()
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["scenario"] == "tampered_stage2"
        assert b2["model_id"] == settings.STAGE2_MODEL_ID
        assert b2["status"] == "HASH_MISMATCH"
        assert b2["action_taken"] == "STAGE2_LOAD_BLOCKED"

        # G03: Hierarchical inference rejected with HTTP 503
        hier = tc.post("/predict/hierarchical", json={"features": {"dur": 0.1}})
        assert hier.status_code == 503

        # G04: Stage 2 status is HASH_MISMATCH (not ordinary UNVERIFIED/VERIFIED), so fallback is forbidden
        s2_status = tc.get("/model/status?target=stage2").json()
        assert s2_status["verification_status"] == "HASH_MISMATCH"
        assert s2_status["is_loaded"] is False

        # Stage 2 audit evidence recorded
        events = tc.get("/audit/events?limit=20").json()["events"]
        assert any(
            e["event_type"] == "MODEL_REPLACEMENT_DETECTED" and e["model_id"] == settings.STAGE2_MODEL_ID
            for e in events
        )

        # Restore and verify canonical hashes untouched
        assert tc.post("/demo/model-replacement/reset").status_code == 200
        assert tc.get("/model/status?target=stage2").json()["verification_status"] == "UNVERIFIED"

    assert _sha256_file(settings.MODEL_PATH) == s1_hash
    assert _sha256_file(settings.STAGE2_MODEL_PATH) == s2_hash


def test_g13_g14_concurrent_security_scenarios_and_restoration(tmp_path: Path):
    app, _, _ = _make_client_app(tmp_path)

    with TestClient(app) as tc:
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        with ThreadPoolExecutor(max_workers=3) as pool:
            f1 = pool.submit(tc.post, "/security/test-scenario", json={"scenario": "tampered_stage2"})
            f2 = pool.submit(tc.post, "/model/load?target=stage1")
            f3 = pool.submit(tc.post, "/demo/model-replacement/reset")
            assert f1.result(timeout=10.0).status_code == 200
            assert f2.result(timeout=10.0).status_code in (200, 400)
            assert f3.result(timeout=10.0).status_code == 200

        s1 = tc.get("/model/status?target=stage1").json()
        s2 = tc.get("/model/status?target=stage2").json()
        assert not (s1["is_loaded"] and s1["verification_status"] != "VERIFIED")
        assert not (s2["is_loaded"] and s2["verification_status"] != "VERIFIED")


def test_g16_canonical_restoration_fails_closed_and_audits_on_corrupt_or_missing_canonical(tmp_path: Path, monkeypatch):
    app, s1_hash, s2_hash = _make_client_app(tmp_path)
    fake_s2 = tmp_path / "corrupt_s2.joblib"
    fake_s2.write_bytes(b"corrupted-stage2-bytes")

    with TestClient(app) as tc:
        # Verify & load both first
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        assert tc.post("/model/verify?target=stage2").json()["verified"] is True
        assert tc.post("/model/load").json()["hierarchical_ready"] is True

        # Point STAGE2_MODEL_PATH at isolated corrupt file during restoration check
        monkeypatch.setattr(settings, "STAGE2_MODEL_PATH", fake_s2)
        res = tc.post("/demo/model-replacement/reset")
        assert res.status_code == 500
        assert "hash" in res.json()["detail"].lower()

        # Both models must be unloaded / fail-closed and Stage 2 marked HASH_MISMATCH
        s1 = tc.get("/model/status?target=stage1").json()
        s2 = tc.get("/model/status?target=stage2").json()
        assert s1["is_loaded"] is False
        assert s2["is_loaded"] is False
        assert s2["verification_status"] == "HASH_MISMATCH"

        events = tc.get("/audit/events?limit=10").json()["events"]
        assert any(
            e["event_type"] == "MODEL_LOAD_BLOCKED" and e["verification_status"] == "HASH_MISMATCH"
            for e in events
        )


def test_g17_stage2_tamper_preserves_direct_stage1_predict_while_blocking_hierarchical(tmp_path: Path):
    import pandas as pd

    app, _, _ = _make_client_app(tmp_path)
    df_row = pd.read_csv(settings.TESTING_DATASET_PATH, nrows=1)
    feat_cols = [c for c in df_row.columns if c not in ("id", "label", "attack_cat")]
    features = df_row.loc[0, feat_cols].to_dict()

    with TestClient(app) as tc:
        assert tc.post("/model/verify?target=stage1").json()["verified"] is True
        assert tc.post("/model/verify?target=stage2").json()["verified"] is True
        assert tc.post("/model/load").json()["hierarchical_ready"] is True

        # Tamper Stage 2 while Stage 1 remains independently authorized
        r2 = tc.post("/security/test-scenario", json={"scenario": "tampered_stage2"})
        assert r2.status_code == 200
        assert r2.json()["status"] == "HASH_MISMATCH"

        # Hierarchical endpoint MUST fail closed (503) and Stage 2 status MUST block auto-fallback
        assert tc.post("/predict/hierarchical", json={"features": features}).status_code == 503
        assert tc.get("/model/status?target=stage2").json()["verification_status"] == "HASH_MISMATCH"

        # Direct Stage 1 /predict remains independently authorized and functional
        direct = tc.post("/predict", json={"features": features})
        assert direct.status_code == 200
        assert direct.json()["prediction"] in ("Benign", "Attack")
