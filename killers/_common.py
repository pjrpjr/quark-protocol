"""Shared clean-room utilities, receipt hashing, UPL notices, and live gateway metadata."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from typing import Any

VERSION = "1.0.0"

DEFAULT_GATEWAY_BASE_URL = "https://raf.fastmesh.dev"

UPL_DISCLAIMER = (
    "NOTICE — NOT LEGAL, TAX, ACCOUNTING, OR CUSTOMS BROKERAGE ADVICE (UPL): "
    "This tool produces deterministic informational pre-check calculations from "
    "user-supplied data and embedded public baseline tables. It is not a law firm, "
    "CPA firm, licensed customs broker, or registered compliance advisor, and does "
    "not constitute legal, tax, regulatory, or customs brokerage advice. Consult "
    "licensed counsel, a CPA, or a licensed customs broker before filing official "
    "declarations or taking adverse action."
)


def independent_alternative_notice(incumbent: str) -> str:
    """Return the mandatory non-affiliation notice for an incumbent vendor."""
    return f"Independent alternative; not affiliated with or endorsed by {incumbent}."


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload into deterministic sorted compact ASCII JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def canonical_sha256_receipt(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 Z format (no deprecation warnings)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_repo_root() -> Path:
    """Dynamically resolve repository root relative to this module."""
    return Path(__file__).resolve().parent.parent


def _read_gateway_spec(repo_root: Path) -> dict[str, Any]:
    spec_path = repo_root / "spec" / "gateway_endpoints.json"
    if not spec_path.is_file():
        return {}
    try:
        data = json.loads(spec_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def build_upgrade_live_block(slug: str) -> dict[str, Any]:
    """Build Sovereign Live Gateway metadata pointing to /mcp, /llms.txt, and $49 /crucible."""
    repo_root = get_repo_root()
    spec_data = _read_gateway_spec(repo_root)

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

    if env_gateway or env_mcp or env_crucible:
        source = "env_override"
    elif spec_data:
        source = "spec/gateway_endpoints.json"
    else:
        source = "default_fallback"

    return {
        "mode": "sovereign_live_gateway",
        "killer_slug": slug,
        "gateway_base_url": base_url,
        "mcp_url": mcp_url,
        "llms_txt_url": llms_txt_url,
        "crucible_url": crucible_url,
        "bounty_crucible_price_usd": 49,
        "crucible_name": "SaaS Slaughter Bounty Crucible",
        "crucible_offer": (
            "$49 SaaS Slaughter Bounty Crucible: live adversarial benchmark harness, "
            "continuously updated 2026 regulatory tables, and signed M-RCP receipt attestation."
        ),
        "endpoints_source": source,
    }


def wrap_result(
    *,
    tool: str,
    slug: str,
    incumbent: str,
    inputs: Any,
    summary: dict[str, Any],
    findings: list[dict[str, Any]],
    version: str = VERSION,
    upgrade_live: bool = False,
    redacted_inputs_for_hash: Any | None = None,
) -> dict[str, Any]:
    """Wrap killer output in the canonical deterministic QXP verification envelope.

    Note: sha256_receipt is computed strictly over deterministic fields EXCLUDING
    evaluated_at_utc so repeated invocations on identical inputs yield the same receipt.
    """
    hash_target = redacted_inputs_for_hash if redacted_inputs_for_hash is not None else inputs
    deterministic_inputs_hash = canonical_sha256_receipt(hash_target)
    alt_notice = independent_alternative_notice(incumbent)

    deterministic_payload = {
        "tool": tool,
        "slug": slug,
        "version": version,
        "summary": summary,
        "findings": findings,
        "deterministic_inputs_hash": deterministic_inputs_hash,
        "upl_disclaimer": UPL_DISCLAIMER,
        "independent_alternative_notice": alt_notice,
    }
    sha256_receipt = canonical_sha256_receipt(deterministic_payload)

    result: dict[str, Any] = {
        "tool": tool,
        "slug": slug,
        "version": version,
        "evaluated_at_utc": utc_now_iso(),
        "summary": summary,
        "findings": findings,
        "deterministic_inputs_hash": deterministic_inputs_hash,
        "sha256_receipt": sha256_receipt,
        "upl_disclaimer": UPL_DISCLAIMER,
        "independent_alternative_notice": alt_notice,
    }
    if upgrade_live:
        result["upgrade_live"] = build_upgrade_live_block(slug)
    return result
