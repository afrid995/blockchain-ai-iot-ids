"""Solidity compilation script for ModelRegistry and AuditAnchorRegistry smart contracts.

Uses solcx to compile smart contracts and saves ABI and Bytecode artifacts
to blockchain/artifacts/<ContractName>.json.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import solcx

DEFAULT_SOLC_VERSION = "0.8.20"


def _ensure_solc(solc_version: str = DEFAULT_SOLC_VERSION) -> None:
    installed = solcx.get_installed_solc_versions()
    if not any(str(v).startswith(solc_version) for v in installed):
        print(f"Installing solc {solc_version}...")
        solcx.install_solc(solc_version)
    solcx.set_solc_version(solc_version)


def compile_named_contract(
    contract_name: str,
    contract_file: str | Path,
    output_dir: str | Path = "blockchain/artifacts",
    solc_version: str = DEFAULT_SOLC_VERSION,
) -> Path:
    """Compile a Solidity contract by name and write its ABI + bytecode JSON artifact."""
    contract_path = Path(contract_file)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if not contract_path.exists():
        raise FileNotFoundError(f"Contract file not found at: {contract_path.resolve()}")

    _ensure_solc(solc_version)

    print(f"Compiling {contract_path.name} ({contract_name}) with solc {solc_version}...")
    compiled = solcx.compile_files(
        [str(contract_path)],
        output_values=["abi", "bin"],
        solc_version=solc_version,
    )

    key = None
    for k in compiled.keys():
        if k.endswith(f":{contract_name}") or contract_name in k:
            key = k
            break

    if not key:
        raise ValueError(
            f"Could not locate {contract_name} contract in compiled output: {list(compiled.keys())}"
        )

    contract_data = {
        "contractName": contract_name,
        "solcVersion": solc_version,
        "abi": compiled[key]["abi"],
        "bytecode": compiled[key]["bin"],
    }

    out_file = out_dir / f"{contract_name}.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(contract_data, f, indent=2)

    print(f"Compilation successful! Artifact saved to: {out_file}")
    return out_file


def compile_contract(
    contract_file: str | Path = "blockchain/contracts/ModelRegistry.sol",
    output_dir: str | Path = "blockchain/artifacts",
    solc_version: str = DEFAULT_SOLC_VERSION,
) -> Path:
    """Compile ModelRegistry.sol (preserving existing Phase 2 interface and artifact)."""
    return compile_named_contract(
        contract_name="ModelRegistry",
        contract_file=contract_file,
        output_dir=output_dir,
        solc_version=solc_version,
    )


def compile_audit_anchor_contract(
    contract_file: str | Path = "blockchain/contracts/AuditAnchorRegistry.sol",
    output_dir: str | Path = "blockchain/artifacts",
    solc_version: str = DEFAULT_SOLC_VERSION,
) -> Path:
    """Compile AuditAnchorRegistry.sol and write blockchain/artifacts/AuditAnchorRegistry.json."""
    return compile_named_contract(
        contract_name="AuditAnchorRegistry",
        contract_file=contract_file,
        output_dir=output_dir,
        solc_version=solc_version,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Compile Solidity smart contracts.")
    parser.add_argument(
        "--contract",
        choices=("model_registry", "audit_anchor", "all"),
        default="model_registry",
        help="Target contract(s) to compile (default: model_registry).",
    )
    args = parser.parse_args()

    if args.contract in ("model_registry", "all"):
        compile_contract()
    if args.contract in ("audit_anchor", "all"):
        compile_audit_anchor_contract()


if __name__ == "__main__":
    main()
