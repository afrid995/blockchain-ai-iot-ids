"""Safe deployment script for AuditAnchorRegistry smart contract.

Writes metadata ONLY to blockchain/deployment/audit_anchor_deployment.json
(never touching blockchain/deployment/deployment.json or ModelRegistry).
Refuses to silently overwrite existing deployment metadata on mismatch/missing code
unless --force-redeploy is explicitly supplied.
"""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

from core.audit_anchor_client import (
    DEFAULT_AUDIT_ANCHOR_ARTIFACT_PATH,
    DEFAULT_AUDIT_ANCHOR_DEPLOYMENT_PATH,
    AuditAnchorClient,
    AuditAnchorError,
)


def deploy_audit_anchor(
    deployment_output: str | Path = DEFAULT_AUDIT_ANCHOR_DEPLOYMENT_PATH,
    artifact_path: str | Path = DEFAULT_AUDIT_ANCHOR_ARTIFACT_PATH,
    rpc_url: Optional[str] = None,
    force_redeploy: bool = False,
    provider: Optional[Any] = None,
) -> Dict[str, Any]:
    """Deploy or safely validate/reuse an existing AuditAnchorRegistry deployment."""
    dep_path = Path(deployment_output)

    if dep_path.exists() and not force_redeploy:
        try:
            with open(dep_path, "r", encoding="utf-8") as f:
                existing_meta = json.load(f)
        except Exception as exc:
            raise AuditAnchorError(
                "AUDIT_DEPLOYMENT_MISMATCH",
                f"Existing deployment metadata at {dep_path} is unreadable/corrupt: {exc}",
            ) from exc

        client = AuditAnchorClient(
            provider=provider,
            rpc_url=rpc_url,
            contract_address=existing_meta.get("contract_address"),
            artifact_path=artifact_path,
            deployment_metadata=existing_meta,
        )
        live = client.validate_deployment_context(existing_meta)
        return {
            **existing_meta,
            **live,
            "deployment_action": "REUSED_VALID_DEPLOYMENT",
        }

    existed_before = dep_path.exists()
    backup_path: Optional[Path] = None
    previous_address: Optional[str] = None
    if existed_before and force_redeploy:
        try:
            previous_address = json.loads(dep_path.read_text(encoding="utf-8")).get("contract_address")
        except Exception:
            previous_address = None
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = dep_path.with_name(f"{dep_path.stem}.backup_{ts}{dep_path.suffix}")
        shutil.copy2(dep_path, backup_path)

    client = AuditAnchorClient(
        provider=provider,
        rpc_url=rpc_url,
        artifact_path=artifact_path,
    )
    info = client.deploy_contract(deployment_file=dep_path)
    out: Dict[str, Any] = {
        **info,
        "deployment_action": "REDEPLOYED_FORCED" if existed_before else "DEPLOYED_NEW",
    }
    if backup_path is not None:
        out["previous_deployment_backup"] = str(backup_path)
        out["replaced_previous_address"] = previous_address
        out["continuity_disclosure"] = (
            "Explicit --force-redeploy created a new AuditAnchorRegistry contract; "
            "prior checkpoint continuity is not claimed on the replacement contract."
        )
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Deploy AuditAnchorRegistry smart contract safely.")
    parser.add_argument("--rpc-url", default=None, help="Explicit EVM JSON-RPC URL.")
    parser.add_argument(
        "--deployment-output",
        default=DEFAULT_AUDIT_ANCHOR_DEPLOYMENT_PATH,
        help="Target deployment metadata JSON path.",
    )
    parser.add_argument(
        "--force-redeploy",
        action="store_true",
        help="Explicitly deploy a new AuditAnchorRegistry even if deployment metadata exists.",
    )
    args = parser.parse_args()

    result = deploy_audit_anchor(
        deployment_output=args.deployment_output,
        rpc_url=args.rpc_url,
        force_redeploy=args.force_redeploy,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
