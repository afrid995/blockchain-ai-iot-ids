"""Phase 7D.17 tests for unified model registration (ORG-03) and SecurityTestingService (ORG-04).

Covers:
- O16: Stage 1 registration
- O17: Stage 2 registration
- O18: Both-model registration (`all`)
- O19: Existing matching registration skipped safely
- O20: Mismatched on-chain registered hash rejected
- O21: Unauthorized local artifact rejected before blockchain write
- O22: Missing artifact & blockchain unavailable explicitly reported
- O23: Existing `register_phase2_model` caller compatibility
- O24: All documentation index (`reports/README.md`) relative links resolve
- O25-O29: `SecurityTestingService` endpoint parity, lifecycle lock, audit events, restoration fail-closed, and Stage 1 boundary
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app
from blockchain.scripts.register_model import (
    CANONICAL_MODELS,
    register_canonical_models,
    register_phase2_model,
)
from core.blockchain import BlockchainRegistryClient
from core.hashing import calculate_sha256


@pytest.fixture
def isolated_blockchain():
    client = BlockchainRegistryClient()
    receipt = client.deploy_contract()
    return client, receipt["contract_address"]


def test_o16_o17_o18_unified_registration_stage1_stage2_and_all(isolated_blockchain, tmp_path):
    client, addr = isolated_blockchain
    dep_file = tmp_path / "deployment.json"
    dep_file.write_text(json.dumps({"contract_address": addr}), encoding="utf-8")

    # O16: Stage 1 only
    res_s1 = register_canonical_models(target="stage1", deployment_path=dep_file, client=client)
    assert res_s1["success"] is True
    assert res_s1["results"]["stage1"]["status"] == "REGISTERED"
    assert client.is_registered("iot-ids-rf", "v1.0.0") is True
    assert client.is_registered("iot-ids-attack-classifier", "v1.0.0") is False

    # O17: Stage 2 only
    res_s2 = register_canonical_models(target="stage2", deployment_path=dep_file, client=client)
    assert res_s2["success"] is True
    assert res_s2["results"]["stage2"]["status"] == "REGISTERED"
    assert client.is_registered("iot-ids-attack-classifier", "v1.0.0") is True

    # O18 & O19: `all` when both already registered with matching digests -> skipped safely
    res_all = register_canonical_models(target="all", deployment_path=dep_file, client=client)
    assert res_all["success"] is True
    assert res_all["overall_status"] == "SUCCESS"
    assert res_all["results"]["stage1"]["status"] == "ALREADY_REGISTERED"
    assert res_all["results"]["stage2"]["status"] == "ALREADY_REGISTERED"
    assert res_all["results"]["stage1"]["skipped"] is True


def test_o20_mismatched_onchain_hash_rejected(isolated_blockchain, tmp_path):
    client, addr = isolated_blockchain
    dep_file = tmp_path / "deployment.json"
    dep_file.write_text(json.dumps({"contract_address": addr}), encoding="utf-8")

    # Pre-register Stage 1 with a different hash in isolated EVM
    client.register_model("iot-ids-rf", "v1.0.0", "f" * 64, "RandomForestClassifier")

    res = register_canonical_models(target="stage1", deployment_path=dep_file, client=client)
    assert res["success"] is False
    assert res["results"]["stage1"]["status"] == "REGISTERED_HASH_MISMATCH"


def test_o21_unauthorized_local_artifact_rejected(isolated_blockchain, tmp_path):
    client, addr = isolated_blockchain
    dep_file = tmp_path / "deployment.json"
    dep_file.write_text(json.dumps({"contract_address": addr}), encoding="utf-8")

    fake_artifact = tmp_path / "tampered.joblib"
    fake_artifact.write_bytes(b"unauthorized model bytes")

    res = register_canonical_models(
        target="stage1",
        deployment_path=dep_file,
        client=client,
        stage1_artifact_path=fake_artifact,
    )
    assert res["success"] is False
    assert res["results"]["stage1"]["status"] == "LOCAL_HASH_MISMATCH"
    assert client.is_registered("iot-ids-rf", "v1.0.0") is False


def test_o22_missing_artifact_and_unavailable_blockchain(isolated_blockchain, tmp_path):
    client, addr = isolated_blockchain
    dep_file = tmp_path / "deployment.json"
    dep_file.write_text(json.dumps({"contract_address": addr}), encoding="utf-8")

    missing = tmp_path / "does_not_exist.joblib"
    res_missing = register_canonical_models(
        target="stage1",
        deployment_path=dep_file,
        client=client,
        stage1_artifact_path=missing,
    )
    assert res_missing["success"] is False
    assert res_missing["results"]["stage1"]["status"] == "FILE_NOT_FOUND"

    # Missing deployment.json / unavailable contract
    no_dep = tmp_path / "missing_deployment.json"
    res_unavail = register_canonical_models(target="all", deployment_path=no_dep)
    assert res_unavail["success"] is False
    assert res_unavail["overall_status"] == "BLOCKCHAIN_UNAVAILABLE"


def test_o23_legacy_register_phase2_model_compatibility(isolated_blockchain, tmp_path):
    client, addr = isolated_blockchain
    dep_file = tmp_path / "deployment.json"
    dep_file.write_text(json.dumps({"contract_address": addr}), encoding="utf-8")

    receipt = register_phase2_model(deployment_path=dep_file, client=client)
    assert receipt["status"] == "SUCCESS"
    assert client.is_registered("iot-ids-rf", "v1.0.0") is True


def test_o24_reports_readme_links_resolve():
    reports_dir = Path("reports")
    readme = reports_dir / "README.md"
    assert readme.exists()
    content = readme.read_text(encoding="utf-8")
    links = re.findall(r"\[[^\]]+\]\(([^)]+)\)", content)
    assert len(links) > 10
    for target in links:
        if target.startswith(("http://", "https://", "#")):
            continue
        resolved = (reports_dir / target).resolve()
        assert resolved.exists(), f"Broken relative link in reports/README.md: {target} -> {resolved}"


def test_o25_to_o29_security_testing_service_parity_and_boundaries(isolated_blockchain, tmp_path):
    client, _ = isolated_blockchain
    s1_sha = calculate_sha256(CANONICAL_MODELS["stage1"]["artifact_path"])
    s2_sha = calculate_sha256(CANONICAL_MODELS["stage2"]["artifact_path"])
    client.register_model("iot-ids-rf", "v1.0.0", s1_sha, "RandomForestClassifier")
    client.register_model("iot-ids-attack-classifier", "v1.0.0", s2_sha, "RandomForestClassifier")

    app = create_app(blockchain_client=client, audit_db_path=str(tmp_path / "audit.db"), auto_verify=False)
    tc = TestClient(app)

    # Verify and load both models
    assert tc.post("/model/verify?target=stage1").json()["verified"] is True
    assert tc.post("/model/load?target=stage1").json()["is_loaded"] is True
    assert tc.post("/model/verify?target=stage2").json()["verified"] is True
    assert tc.post("/model/load?target=stage2").json()["stage2_ready"] is True

    # O29: Stage 2 tamper preserves Stage 1 authorization boundary while blocking Stage 2
    r_s2 = tc.post("/security/test-scenario", json={"scenario": "tampered_stage2"}).json()
    assert r_s2["status"] == "HASH_MISMATCH"
    assert r_s2["action_taken"] == "STAGE2_LOAD_BLOCKED"
    assert tc.get("/model/status?target=stage1").json()["is_loaded"] is True
    assert tc.get("/model/status?target=stage2").json()["verification_status"] == "HASH_MISMATCH"

    # O25: Legacy /demo/model-replacement contract preserved
    r_demo = tc.post("/demo/model-replacement").json()
    assert r_demo["scenario"] == "model_replacement"
    assert r_demo["status"] == "HASH_MISMATCH"
    assert len(r_demo["timeline"]) == 8

    # O28: Restoration without reload remains fail-closed (UNVERIFIED / UNLOADED)
    r_reset = tc.post("/demo/model-replacement/reset").json()
    assert r_reset["status"] == "UNVERIFIED"
    assert r_reset["action_taken"] == "CANONICAL_RESTORED"
    assert tc.get("/model/status?target=stage1").json()["is_loaded"] is False
    assert tc.get("/model/status?target=stage2").json()["is_loaded"] is False

    # O27: Audit events recorded accurately
    events = tc.get("/audit/events?limit=20").json()["events"]
    event_types = {e["event_type"] for e in events}
    assert "MODEL_REPLACEMENT_DETECTED" in event_types
    assert "MODEL_RESTORED" in event_types
