"""CleanSBOM offline SPDX/CycloneDX parser & M&A license contagion killer."""

from .engine import (
    INCUMBENT,
    INCUMBENT_PRICING_URL,
    SLUG,
    TOOL_NAME,
    evaluate_license_expression,
    run,
)

__all__ = [
    "INCUMBENT",
    "INCUMBENT_PRICING_URL",
    "SLUG",
    "TOOL_NAME",
    "evaluate_license_expression",
    "run",
]
