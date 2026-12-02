"""Stdio JSON-RPC 2.0 MCP server for Quark-Protocol (QXP/1.0).

Supports both Content-Length framed messages and newline-delimited JSON-RPC
stdio transport using Python 3.12+ stdlib only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from quark_cli import __version__
from quark_cli.config import resolve_repo_root
from quark_cli.lh100 import run_lh100, validate_tda_data

PROTOCOL_VERSION = "2024-11-05"

KILLER_TOOL_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "quark_dutyslice",
        "dutyslice",
        "Compute US post-de-minimis / EU EUR 3 per HS line customs, VAT, MPF, HMF, and Form 5106 checks (independent alternative to Zonos).",
    ),
    (
        "quark_cleansbom",
        "cleansbom",
        "Parse SPDX/CycloneDX JSON, evaluate SPDX license expressions, and classify M&A copyleft contagion risk (independent alternative to FOSSA).",
    ),
    (
        "quark_clearscreen",
        "clearscreen",
        "Normalize Unicode names, run deterministic fuzzy watchlist matching, validate IRS EIN/TIN and ISO 17442 LEI checksums (independent alternative to Castellum.AI).",
    ),
    (
        "quark_tariffguard",
        "tariffguard",
        "Validate HTS-10/HS-6 codes, flag Section 301/232 and 19 CFR 177.9 traps, and verify CTH/CTSH/RVC Rules of Origin (independent alternative to Avalara Cross-Border).",
    ),
    (
        "quark_privacysbom",
        "privacysbom",
        "Scan PII/PHI inventories with Luhn PAN detection, 18 HIPAA Safe Harbor checks, and GDPR Ch.V transfer checks without echoing raw PII (independent alternative to OneTrust Data Mapping).",
    ),
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    *[
        {
            "name": tool_name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "description": f"Input payload for {slug} (either direct killer fields or {{'payload': {{...}}, 'upgrade_live': false}}).",
                "properties": {
                    "payload": {"type": "object", "description": "Optional explicit killer input wrapper."},
                    "upgrade_live": {
                        "type": "boolean",
                        "default": False,
                        "description": "Include Sovereign Live Gateway (/mcp, /llms.txt, $49 /crucible) metadata.",
                    },
                },
                "additionalProperties": True,
            },
        }
        for tool_name, slug, description in KILLER_TOOL_SPECS
    ],
    {
        "name": "quark_lh100_validate",
        "description": "Run the LH-100 Anti-Second-Gen-Glue & Constitutional PR Gate on a TDA JSON payload or repository path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tda": {"type": "object", "description": "In-memory TDA JSON object to validate."},
                "path": {"type": "string", "description": "File or directory path containing TDA JSON files."},
            },
            "additionalProperties": True,
        },
    },
    {
        "name": "quark_tda_lookup",
        "description": "Look up static QXP/1.0 TDA packs under spec/tda/ by tda_id, generation, or v2_op.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tda_id": {"type": "string", "description": "Exact TDA identifier (e.g. TDA-01A)."},
                "generation": {"type": "string", "description": "Generation filter (Gen 0, Gen 1, Gen 2, Gen 3)."},
                "v2_op": {"type": "string", "description": "V2-OP target filter (e.g. V2-OP-05)."},
                "include_details": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
]

_KILLER_TOOL_MAP: dict[str, str] = {tool_name: slug for tool_name, slug, _ in KILLER_TOOL_SPECS}


def _extract_killer_payload(arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    args_copy = dict(arguments)
    upgrade_live = bool(args_copy.pop("upgrade_live", False))
    if isinstance(args_copy.get("payload"), dict) and len(args_copy) == 1:
        return dict(args_copy["payload"]), upgrade_live
    if isinstance(args_copy.get("input"), dict) and len(args_copy) == 1:
        return dict(args_copy["input"]), upgrade_live
    return args_copy, upgrade_live


def _tool_tda_lookup(arguments: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    tda_dir = repo_root / "spec" / "tda"
    if not tda_dir.is_dir():
        raise FileNotFoundError("spec/tda directory not found")

    tda_id_filter = str(arguments.get("tda_id", "")).strip()
    gen_filter = str(arguments.get("generation", "")).strip()
    v2_op_filter = str(arguments.get("v2_op", "")).strip()
    include_details = bool(arguments.get("include_details", True))

    matches: list[dict[str, Any]] = []
    for path in sorted(tda_dir.glob("TDA-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if tda_id_filter and data.get("tda_id") != tda_id_filter:
            continue
        if gen_filter and data.get("generation") != gen_filter:
            continue
        if v2_op_filter and data.get("v2_op") != v2_op_filter:
            continue
        if include_details:
            matches.append(data)
        else:
            matches.append({
                "tda_id": data.get("tda_id"),
                "name": data.get("name"),
                "generation": data.get("generation"),
                "v2_op": data.get("v2_op"),
                "reference_build_cost_usd": data.get("reference_build_cost_usd"),
                "maturity_tier": data.get("maturity_tier"),
            })

    total_cost = sum(
        item.get("reference_build_cost_usd", 0)
        for item in matches
        if isinstance(item.get("reference_build_cost_usd"), (int, float))
        and not isinstance(item.get("reference_build_cost_usd"), bool)
    )
    return {
        "count": len(matches),
        "total_reference_build_cost_usd": total_cost,
        "tdas": matches,
    }


def _tool_lh100_validate(arguments: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    if "path" in arguments and isinstance(arguments["path"], str) and arguments["path"].strip():
        return run_lh100(arguments["path"].strip(), repo_root=repo_root)

    if "tda" in arguments and isinstance(arguments["tda"], dict):
        tda_obj = arguments["tda"]
    elif "tda_id" in arguments or "schema_version" in arguments:
        tda_obj = arguments
    else:
        raise ValueError("Provide either 'tda' (object) or 'path' (string) to quark_lh100_validate")

    violations = validate_tda_data(tda_obj, source_name="<mcp-input>", repo_root=repo_root)
    passed = len(violations) == 0
    receipt_payload = json.dumps(
        {"passed": passed, "checked_files": 1, "tda": tda_obj, "violations": violations},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    import hashlib

    return {
        "passed": passed,
        "checked_files": 1,
        "violations": violations,
        "elapsed_ms": 0,
        "sha256_receipt": hashlib.sha256(receipt_payload).hexdigest(),
    }


def execute_tool(name: str, arguments: dict[str, Any], *, repo_root: Path | None = None) -> dict[str, Any]:
    """Dispatch a single MCP tool call and return its structured JSON result."""
    root = resolve_repo_root(repo_root)

    if name in _KILLER_TOOL_MAP:
        slug = _KILLER_TOOL_MAP[name]
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        import killers

        payload, upgrade_live = _extract_killer_payload(arguments)
        return killers.run_killer(slug, payload, upgrade_live=upgrade_live)

    if name == "quark_lh100_validate":
        return _tool_lh100_validate(arguments, root)

    if name == "quark_tda_lookup":
        return _tool_tda_lookup(arguments, root)

    raise KeyError(f"Unknown tool: {name}")


def handle_jsonrpc_message(
    msg: dict[str, Any],
    *,
    repo_root: Path | None = None,
) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 request or notification. Returns None for notifications."""
    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params")

    if not isinstance(method, str):
        if has_id:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: missing method"},
            }
        return None

    # Notifications carry no id (or explicitly notifications/* without id).
    if not has_id or method.startswith("notifications/"):
        return None

    if params is None:
        params_dict: dict[str, Any] = {}
    elif isinstance(params, dict):
        params_dict = params
    else:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Invalid params: must be an object"},
        }

    if method == "initialize":
        client_proto = params_dict.get("protocolVersion")
        proto = str(client_proto) if isinstance(client_proto, str) and client_proto.strip() else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "quark-protocol", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "tools/call":
        tool_name = params_dict.get("name")
        raw_args = params_dict.get("arguments", {})
        if not isinstance(tool_name, str) or not tool_name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: missing tool 'name'"},
            }
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object"},
            }

        try:
            result = execute_tool(tool_name, raw_args, repo_root=repo_root)
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:
            err_payload = {"error": str(exc), "tool": tool_name}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, indent=2, sort_keys=True)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result, indent=2, sort_keys=True)}],
                "structuredContent": result,
                "isError": False,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_exact(stream: BinaryIO, nbytes: int) -> bytes:
    chunks: list[bytes] = []
    remaining = nbytes
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_framed_message(in_stream: BinaryIO) -> tuple[dict[str, Any] | None, str, str | None]:
    """Read one JSON-RPC message (Content-Length framed or newline-delimited).

    Returns (parsed_message_or_none, framing_mode, parse_error_or_none).
    framing_mode is 'eof', 'content_length', or 'ndjson'.
    """
    while True:
        line = in_stream.readline()
        if not line:
            return None, "eof", None
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.startswith(b"{") or stripped.startswith(b"["):
            try:
                decoded = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, "ndjson", f"Parse error: {exc}"
            if not isinstance(decoded, dict):
                return None, "ndjson", "JSON-RPC payload must be an object"
            return decoded, "ndjson", None

        # Content-Length / header block
        headers: dict[str, str] = {}
        current_line = line
        while True:
            text_line = current_line.decode("ascii", errors="replace").strip()
            if not text_line:
                break
            if ":" in text_line:
                k, v = text_line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            current_line = in_stream.readline()
            if not current_line:
                return None, "eof", "Unexpected EOF reading headers"

        length_raw = headers.get("content-length")
        if length_raw is None:
            return None, "content_length", "Missing Content-Length header"
        try:
            content_length = int(length_raw)
        except ValueError:
            return None, "content_length", f"Invalid Content-Length: {length_raw!r}"
        if content_length < 0:
            return None, "content_length", f"Negative Content-Length: {content_length}"

        body = _read_exact(in_stream, content_length)
        if len(body) < content_length:
            return None, "content_length", "Truncated Content-Length body"
        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, "content_length", f"Parse error: {exc}"
        if not isinstance(decoded, dict):
            return None, "content_length", "JSON-RPC payload must be an object"
        return decoded, "content_length", None


def write_framed_message(out_stream: BinaryIO, payload: dict[str, Any], framing_mode: str) -> None:
    """Write a JSON-RPC response in either Content-Length or newline-delimited mode."""
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing_mode == "content_length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        out_stream.write(header + encoded)
    else:
        out_stream.write(encoded + b"\n")
    out_stream.flush()


def serve_stdio(
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
    *,
    repo_root: Path | None = None,
) -> int:
    """Run the stdio MCP JSON-RPC 2.0 event loop until EOF."""
    stdin_bin = in_stream if in_stream is not None else sys.stdin.buffer
    stdout_bin = out_stream if out_stream is not None else sys.stdout.buffer
    root = resolve_repo_root(repo_root)

    while True:
        msg, framing_mode, parse_err = read_framed_message(stdin_bin)
        if framing_mode == "eof":
            break
        if parse_err is not None:
            write_framed_message(
                stdout_bin,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": parse_err}},
                framing_mode,
            )
            continue
        assert msg is not None
        response = handle_jsonrpc_message(msg, repo_root=root)
        if response is not None:
            write_framed_message(stdout_bin, response, framing_mode)
    return 0
