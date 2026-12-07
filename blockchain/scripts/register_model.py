"""Unified canonical model registration script for ModelRegistry.sol (Phase 7D.17 — ORG-03).

Supports `--target stage1 | stage2 | all` (default: `all`), verifying both local
canonical SHA-256 digests and on-chain registry state before registering.

Does NOT automatically deploy contracts or overwrite existing registry entries.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.blockchain import BlockchainRegistryClient
from core.hashing import calculate_sha256

CANONICAL_MODELS: Dict[str, Dict[str, Any]] = {
    "stage1": {
        "model_id": "iot-ids-rf",
        "version": "v1.0.0",
        "algorithm": "RandomForestClassifier",
        "artifact_path": Path("ml/artifacts/ids_model.joblib"),
        "provenance_path": Path("ml/artifacts/provenance_record.json"),
        "expected_sha256": "dc5e16889ea247a4aa275f44a1b864c63f190bbdd1d1d4a68f1e1345a252e7c5",
    },
    "stage2": {
        "model_id": "iot-ids-attack-classifier",
        "version": "v1.0.0",
        "algorithm": "RandomForestClassifier",
        "artifact_path": Path("ml/artifacts/attack_classifier.joblib"),
        "provenance_path": Path("ml/artifacts/attack_classifier_provenance_record.json"),
        "expected_sha256": "596b98ce0b9ed9bb80c04cea7790d81ec77c6e4470030c32b3739ef007703208",
    },
}


def _resolve_contract_address(
    deployment_path: Path,
    explicit_address: Optional[str] = None,
) -> Optional[str]:
    if explicit_address:
        return explicit_address
    if deployment_path.exists():
        with open(deployment_path, "r", encoding="utf-8") as f:
            dep_data = json.load(f)
            return dep_data.get("contract_address")
    return None


def _register_single_canonical(
    stage_key: str,
    spec: Dict[str, Any],
    client: BlockchainRegistryClient,
    artifact_override: Optional[Path] = None,
    provenance_override: Optional[Path] = None,
) -> Dict[str, Any]:
    art_path = artifact_override if artifact_override is not None else Path(spec["artifact_path"])
    prov_path = provenance_override if provenance_override is not None else Path(spec["provenance_path"])
    canonical_sha = spec["expected_sha256"].lower()
    model_id = spec["model_id"]
    version = spec["version"]
    algorithm = spec["algorithm"]

    if not art_path.exists():
        return {
            "stage": stage_key,
            "model_id": model_id,
            "version": version,
            "success": False,
            "status": "FILE_NOT_FOUND",
            "message": f"Canonical artifact missing at {art_path}",
        }

    # Check local artifact hash against accepted canonical digest (and provenance record if present)
    local_sha = calculate_sha256(art_path).lower()
    expected_sha = canonical_sha
    if prov_path.exists():
        try:
            prov_data = json.loads(prov_path.read_text(encoding="utf-8"))
            prov_sha = str(prov_data["artifact"]["sha256"]).lower()
            if prov_sha != canonical_sha:
                return {
                    "stage": stage_key,
                    "model_id": model_id,
                    "version": version,
                    "success": False,
                    "status": "PROVENANCE_MISMATCH",
                    "local_hash": local_sha,
                    "expected_hash": canonical_sha,
                    "message": "Provenance record digest differs from accepted canonical digest.",
                }
        except Exception as exc:
            return {
                "stage": stage_key,
                "model_id": model_id,
                "version": version,
                "success": False,
                "status": "PROVENANCE_INVALID",
                "message": f"Failed to read provenance record: {exc}",
            }

    if local_sha != expected_sha:
        return {
            "stage": stage_key,
            "model_id": model_id,
            "version": version,
            "success": False,
            "status": "LOCAL_HASH_MISMATCH",
            "local_hash": local_sha,
            "expected_hash": expected_sha,
            "message": (
                f"Local artifact SHA-256 ({local_sha}) differs from accepted canonical digest "
                f"({expected_sha}). Registration aborted."
            ),
        }

    # Check existing on-chain state safely before writing
    try:
        already_registered = client.is_registered(model_id, version)
    except Exception as exc:
        return {
            "stage": stage_key,
            "model_id": model_id,
            "version": version,
            "success": False,
            "status": "BLOCKCHAIN_UNAVAILABLE",
            "message": f"Registry query failed: {exc}",
        }

    if already_registered:
        record = client.get_model(model_id, version)
        onchain_hash = (record or {}).get("model_hash", "").lower()
        if onchain_hash == local_sha:
            return {
                "stage": stage_key,
                "model_id": model_id,
                "version": version,
                "success": True,
                "status": "ALREADY_REGISTERED",
                "skipped": True,
                "local_hash": local_sha,
                "registered_hash": onchain_hash,
                "message": f"{model_id}:{version} already registered with matching digest; skipped safely.",
            }
        return {
            "stage": stage_key,
            "model_id": model_id,
            "version": version,
            "success": False,
            "status": "REGISTERED_HASH_MISMATCH",
            "local_hash": local_sha,
            "registered_hash": onchain_hash,
            "message": (
                f"{model_id}:{version} is already registered with a DIFFERENT digest "
                f"({onchain_hash}); overwrite prohibited."
            ),
        }

    # Execute on-chain registration
    try:
        receipt = client.register_model(
            model_id=model_id,
            version=version,
            model_hash_hex=local_sha,
            algorithm=algorithm,
        )
    except Exception as exc:
        return {
            "stage": stage_key,
            "model_id": model_id,
            "version": version,
            "success": False,
            "status": "REGISTRATION_FAILED",
            "message": f"Blockchain transaction failed: {exc}",
        }

    return {
        "stage": stage_key,
        "model_id": model_id,
        "version": version,
        "success": True,
        "status": "REGISTERED",
        "skipped": False,
        "local_hash": local_sha,
        "registered_hash": local_sha,
        "receipt": receipt,
        "message": f"Registered {model_id}:{version} on ModelRegistry.sol.",
    }


def register_canonical_models(
    target: str = "all",
    deployment_path: str | Path = "blockchain/deployment/deployment.json",
    rpc_url: Optional[str] = None,
    contract_address: Optional[str] = None,
    client: Optional[BlockchainRegistryClient] = None,
    stage1_artifact_path: Optional[str | Path] = None,
    stage2_artifact_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Register Stage 1, Stage 2, or both canonical models with strict pre-checks."""
    if target not in ("stage1", "stage2", "all"):
        raise ValueError(f"Unsupported target '{target}'. Use 'stage1', 'stage2', or 'all'.")

    dep_path = Path(deployment_path)
    resolved_addr = _resolve_contract_address(dep_path, contract_address)

    if client is None:
        if not resolved_addr:
            return {
                "target": target,
                "overall_status": "BLOCKCHAIN_UNAVAILABLE",
                "success": False,
                "results": {},
                "message": "No contract address provided or found in deployment.json. Deploy ModelRegistry.sol first.",
            }
        try:
            client = BlockchainRegistryClient(rpc_url=rpc_url, contract_address=resolved_addr)
        except Exception as exc:
            return {
                "target": target,
                "overall_status": "BLOCKCHAIN_UNAVAILABLE",
                "success": False,
                "results": {},
                "message": f"Failed to initialize blockchain client: {exc}",
            }

    # Verify blockchain connectivity and contract context
    if not client.is_connected() or client.contract is None:
        return {
            "target": target,
            "overall_status": "BLOCKCHAIN_UNAVAILABLE",
            "success": False,
            "results": {},
            "message": "Blockchain node or ModelRegistry contract is unavailable.",
        }

    if resolved_addr and client.contract_address and resolved_addr.lower() != client.contract_address.lower():
        return {
            "target": target,
            "overall_status": "REGISTRY_CONTEXT_MISMATCH",
            "success": False,
            "results": {},
            "message": (
                f"Registry context mismatch: deployment expects {resolved_addr}, "
                f"client is bound to {client.contract_address}."
            ),
        }

    try:
        code = client.w3.eth.get_code(client.contract.address)
        if not code:
            return {
                "target": target,
                "overall_status": "REGISTRY_CONTEXT_MISMATCH",
                "success": False,
                "results": {},
                "message": f"No contract bytecode deployed at {client.contract.address}.",
            }
    except Exception as exc:
        return {
            "target": target,
            "overall_status": "BLOCKCHAIN_UNAVAILABLE",
            "success": False,
            "results": {},
            "message": f"Failed to verify contract bytecode: {exc}",
        }

    stages: List[str] = ["stage1", "stage2"] if target == "all" else [target]
    results: Dict[str, Dict[str, Any]] = {}
    for st in stages:
        override = (
            Path(stage1_artifact_path)
            if st == "stage1" and stage1_artifact_path is not None
            else (Path(stage2_artifact_path) if st == "stage2" and stage2_artifact_path is not None else None)
        )
        results[st] = _register_single_canonical(st, CANONICAL_MODELS[st], client, artifact_override=override)

    successes = [r["success"] for r in results.values()]
    if all(successes):
        overall = "SUCCESS"
        ok = True
    elif any(successes):
        overall = "PARTIAL_FAILURE"
        ok = False
    else:
        overall = "FAILED"
        ok = False

    return {
        "target": target,
        "overall_status": overall,
        "success": ok,
        "contract_address": client.contract_address,
        "results": results,
    }


def register_phase2_model(
    model_artifact_path: str | Path = "ml/artifacts/ids_model.joblib",
    provenance_path: str | Path = "ml/artifacts/provenance_record.json",
    deployment_path: str | Path = "blockchain/deployment/deployment.json",
    client: BlockchainRegistryClient | None = None,
) -> Dict[str, Any]:
    """Backward-compatible helper for Stage 1 registration."""
    outcome = register_canonical_models(
        target="stage1",
        deployment_path=deployment_path,
        client=client,
        stage1_artifact_path=model_artifact_path,
    )
    if not outcome.get("success"):
        stage1_res = outcome.get("results", {}).get("stage1", {})
        raise ValueError(stage1_res.get("message") or outcome.get("message") or "Registration failed")
    return outcome["results"]["stage1"].get("receipt", outcome["results"]["stage1"])


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Register canonical IDS models on ModelRegistry.sol.")
    parser.add_argument(
        "--target",
        choices=["stage1", "stage2", "all"],
        default="all",
        help="Target model(s) to register (default: all).",
    )
    parser.add_argument(
        "--deployment",
        default="blockchain/deployment/deployment.json",
        help="Path to deployment.json.",
    )
    parser.add_argument("--rpc-url", default=None, help="Optional EVM RPC URL override.")
    parser.add_argument("--contract-address", default=None, help="Optional ModelRegistry contract address.")
    args = parser.parse_args(argv)

    summary = register_canonical_models(
        target=args.target,
        deployment_path=args.deployment,
        rpc_url=args.rpc_url,
        contract_address=args.contract_address,
    )
    print(f"Target: {summary['target']} | Overall: {summary['overall_status']}")
    for st, res in summary.get("results", {}).items():
        print(f"  [{st}] {res['model_id']}:{res['version']} -> {res['status']}: {res['message']}")
    if not summary.get("results") and summary.get("message"):
        print(f"  Error: {summary['message']}")
    return 0 if summary.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
