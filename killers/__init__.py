"""Clean-room offline compliance & trade SaaS killer registry."""

from __future__ import annotations

from typing import Any

from ._common import (
    DEFAULT_GATEWAY_BASE_URL,
    UPL_DISCLAIMER,
    VERSION,
    build_upgrade_live_block,
    canonical_json_bytes,
    canonical_sha256_receipt,
    get_repo_root,
    independent_alternative_notice,
    utc_now_iso,
    wrap_result,
)
from . import cleansbom, clearscreen, dutyslice, privacysbom, tariffguard

REGISTRY: dict[str, dict[str, Any]] = {
    dutyslice.SLUG: {
        "slug": dutyslice.SLUG,
        "name": dutyslice.TOOL_NAME,
        "incumbent": dutyslice.INCUMBENT,
        "incumbent_pricing_url": dutyslice.INCUMBENT_PRICING_URL,
        "run": dutyslice.run,
    },
    cleansbom.SLUG: {
        "slug": cleansbom.SLUG,
        "name": cleansbom.TOOL_NAME,
        "incumbent": cleansbom.INCUMBENT,
        "incumbent_pricing_url": cleansbom.INCUMBENT_PRICING_URL,
        "run": cleansbom.run,
    },
    clearscreen.SLUG: {
        "slug": clearscreen.SLUG,
        "name": clearscreen.TOOL_NAME,
        "incumbent": clearscreen.INCUMBENT,
        "incumbent_pricing_url": clearscreen.INCUMBENT_PRICING_URL,
        "run": clearscreen.run,
    },
    tariffguard.SLUG: {
        "slug": tariffguard.SLUG,
        "name": tariffguard.TOOL_NAME,
        "incumbent": tariffguard.INCUMBENT,
        "incumbent_pricing_url": tariffguard.INCUMBENT_PRICING_URL,
        "run": tariffguard.run,
    },
    privacysbom.SLUG: {
        "slug": privacysbom.SLUG,
        "name": privacysbom.TOOL_NAME,
        "incumbent": privacysbom.INCUMBENT,
        "incumbent_pricing_url": privacysbom.INCUMBENT_PRICING_URL,
        "run": privacysbom.run,
    },
}


def get_killer(slug: str) -> dict[str, Any]:
    """Return registry entry for a killer slug."""
    key = str(slug or "").strip().lower()
    if key not in REGISTRY:
        raise ValueError(f"Unknown killer slug: {slug!r}. Available: {sorted(REGISTRY)}")
    return REGISTRY[key]


def list_killers() -> list[dict[str, Any]]:
    """Return metadata entries for all registered killers."""
    return [
        {
            "slug": entry["slug"],
            "name": entry["name"],
            "incumbent": entry["incumbent"],
            "incumbent_pricing_url": entry["incumbent_pricing_url"],
        }
        for entry in REGISTRY.values()
    ]


def run_killer(slug: str, payload: dict[str, Any], upgrade_live: bool = False) -> dict[str, Any]:
    """Dispatch payload to the requested killer slug and wrap deterministic output."""
    entry = get_killer(slug)
    return entry["run"](payload, upgrade_live=upgrade_live)


__all__ = [
    "DEFAULT_GATEWAY_BASE_URL",
    "REGISTRY",
    "UPL_DISCLAIMER",
    "VERSION",
    "build_upgrade_live_block",
    "canonical_json_bytes",
    "canonical_sha256_receipt",
    "cleansbom",
    "clearscreen",
    "dutyslice",
    "get_killer",
    "get_repo_root",
    "independent_alternative_notice",
    "list_killers",
    "privacysbom",
    "run_killer",
    "tariffguard",
    "utc_now_iso",
    "wrap_result",
]
