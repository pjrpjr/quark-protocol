"""Quark-Protocol (QXP v1.0) CLI, LH-100 constitutional PR gate, and stdio MCP server."""

from __future__ import annotations

from pathlib import Path

__version__ = "1.0.0"
PROTOCOL = "QXP/1.0"
REPO_ROOT = Path(__file__).resolve().parent.parent

__all__ = ["__version__", "PROTOCOL", "REPO_ROOT"]
