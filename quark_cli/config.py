"""Dynamic repository path resolution and gateway endpoint configuration."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GATEWAY_BASE_URL = "https://raf.fastmesh.dev"
DEFAULT_REPO_URL = "https://github.com/pjrpjr/quark-protocol"


def resolve_repo_root(repo_root: Path | str | None = None) -> Path:
    """Return resolved repository root, defaulting dynamically to parent of quark_cli."""
    if repo_root is None:
        return REPO_ROOT
    return Path(repo_root).resolve()


def _read_json_dict(path: Path) -> dict[str, Any]:
    """Read a JSON object from disk, returning empty dict if absent or malformed."""
    if not path.is_file():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def load_gateway_endpoints(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Load spec/gateway_endpoints.json with https://raf.fastmesh.dev fallback and env overrides."""
    root = resolve_repo_root(repo_root)
    spec_path = root / "spec" / "gateway_endpoints.json"
    spec_data = _read_json_dict(spec_path)

    env_gateway = os.environ.get("QUARK_GATEWAY_URL", "").strip().rstrip("/")
    env_mcp = os.environ.get("QUARK_MCP_URL", "").strip()
    env_llms = os.environ.get("QUARK_LLMS_TXT_URL", "").strip()
    env_crucible = os.environ.get("QUARK_CRUCIBLE_URL", "").strip()

    spec_base = str(spec_data.get("gateway_base_url", "")).strip().rstrip("/")
    base_url = env_gateway or spec_base or DEFAULT_GATEWAY_BASE_URL

    if env_mcp:
        mcp_url = env_mcp
    elif env_gateway:
        mcp_url = f"{base_url}/mcp"
    else:
        mcp_url = str(spec_data.get("mcp_url", "")).strip() or f"{base_url}/mcp"

    if env_llms:
        llms_txt_url = env_llms
    elif env_gateway:
        llms_txt_url = f"{base_url}/llms.txt"
    else:
        llms_txt_url = str(spec_data.get("llms_txt_url", "")).strip() or f"{base_url}/llms.txt"

    if env_crucible:
        crucible_url = env_crucible
    elif env_gateway:
        crucible_url = f"{base_url}/crucible"
    else:
        crucible_url = str(spec_data.get("crucible_url", "")).strip() or f"{base_url}/crucible"

    if env_gateway:
        proof_graph_url = f"{base_url}/proof-graph"
        proof_graph_api_url = f"{base_url}/v1/proof-graph"
        protocols_url = f"{base_url}/protocols"
        crucible_bounties_url = f"{base_url}/v1/crucible/bounties"
    else:
        proof_graph_url = (
            str(spec_data.get("proof_graph_url") or spec_data.get("proof_graph_html") or "").strip()
            or f"{base_url}/proof-graph"
        )
        proof_graph_api_url = (
            str(spec_data.get("proof_graph_api_url") or spec_data.get("proof_graph_api") or "").strip()
            or f"{base_url}/v1/proof-graph"
        )
        protocols_url = (
            str(spec_data.get("protocols_url") or spec_data.get("protocols_html") or "").strip()
            or f"{base_url}/protocols"
        )
        crucible_bounties_url = (
            str(spec_data.get("crucible_bounties_url") or spec_data.get("crucible_bounties_api") or "").strip()
            or f"{base_url}/v1/crucible/bounties"
        )

    if env_gateway or env_mcp or env_llms or env_crucible:
        source = "env_override"
    elif spec_data:
        source = str(spec_data.get("handoff_source") or "spec/gateway_endpoints.json")
    else:
        source = "default_fallback_overridable_via_QUARK_GATEWAY_URL"

    result: dict[str, Any] = {
        "protocol": str(spec_data.get("protocol") or "QXP/1.0"),
        "repo_url": str(spec_data.get("repo_url") or DEFAULT_REPO_URL),
        "gateway_base_url": base_url,
        "mcp_url": mcp_url,
        "llms_txt_url": llms_txt_url,
        "crucible_url": crucible_url,
        "proof_graph_url": proof_graph_url,
        "proof_graph_api_url": proof_graph_api_url,
        "protocols_url": protocols_url,
        "crucible_bounties_url": crucible_bounties_url,
        "handoff_synced": bool(spec_data.get("handoff_synced", False)),
        "handoff_source": source,
    }
    if isinstance(spec_data.get("v2_op_routes"), dict):
        result["v2_op_routes"] = dict(spec_data["v2_op_routes"])
    return result


def load_spec_json(filename: str, repo_root: Path | str | None = None) -> dict[str, Any]:
    """Load a JSON dictionary from spec/<filename>."""
    root = resolve_repo_root(repo_root)
    return _read_json_dict(root / "spec" / filename)
