"""Command-line interface for Quark-Protocol (QXP/1.0)."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Sequence

from quark_cli import __version__
from quark_cli.config import load_gateway_endpoints, load_spec_json, resolve_repo_root
from quark_cli.lh100 import run_lh100, scan_text_for_secrets_and_paths
from quark_cli.mcp_server import serve_stdio

EXPECTED_KILLER_SLUGS: tuple[str, ...] = (
    "dutyslice",
    "cleansbom",
    "clearscreen",
    "tariffguard",
    "privacysbom",
)

EXCLUDED_HYGIENE_DIRS: frozenset[str] = frozenset({".git", "__pycache__", "market_submissions"})
EXCLUDED_HYGIENE_ROOT_FILES: frozenset[str] = frozenset({"publish_receipts.json"})
FORBIDDEN_SECRET_FILENAMES: frozenset[str] = frozenset({
    ".env",
    ".env.local",
    ".env.production",
    "vault.key",
    "vault.enc",
    "bootstrap_keys.json",
})


def _check_stdlib_only(repo_root: Path, dirs: tuple[str, ...] = ("quark_cli", "killers", "tests")) -> list[str]:
    """Verify via AST that Python packages import only stdlib or repo-local modules."""
    local_pkgs = {"killers", "quark_cli", "tests"}
    for entry in repo_root.iterdir():
        if entry.is_dir() and (entry / "__init__.py").is_file():
            local_pkgs.add(entry.name)
        elif entry.is_file() and entry.suffix == ".py":
            local_pkgs.add(entry.stem)

    allowed = set(sys.stdlib_module_names) | set(sys.builtin_module_names) | local_pkgs
    violations: list[str] = []

    for pkg_name in dirs:
        pkg_dir = repo_root / pkg_name
        if not pkg_dir.is_dir():
            violations.append(f"Missing directory: {pkg_name}/")
            continue
        for py_file in sorted(pkg_dir.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            rel = py_file.relative_to(repo_root)
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel.as_posix())
            except SyntaxError as exc:
                violations.append(f"{rel.as_posix()}: SyntaxError: {exc}")
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top not in allowed:
                            violations.append(f"{rel.as_posix()}:{node.lineno}: disallowed import '{alias.name}'")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        if node.level > len(rel.parts) - 1:
                            violations.append(f"{rel.as_posix()}:{node.lineno}: relative import escapes repo")
                        continue
                    if node.module:
                        top = node.module.split(".")[0]
                        if top not in allowed:
                            violations.append(f"{rel.as_posix()}:{node.lineno}: disallowed from-import '{node.module}'")
    return violations


def _scan_repo_hygiene(repo_root: Path) -> list[dict[str, str]]:
    """Scan public repository files for leaked secrets, local user home paths, and forbidden files."""
    violations: list[dict[str, str]] = []
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if any(part in EXCLUDED_HYGIENE_DIRS for part in rel.parts):
            continue
        if len(rel.parts) == 1 and rel.name in EXCLUDED_HYGIENE_ROOT_FILES:
            continue
        rel_str = rel.as_posix()
        if path.name in FORBIDDEN_SECRET_FILENAMES:
            violations.append({
                "file": rel_str,
                "rule": "forbidden_secret_file",
                "path": "$",
                "message": f"Forbidden secret filename: {path.name}",
            })
            continue
        text = path.read_bytes().decode("utf-8", errors="replace")
        violations.extend(scan_text_for_secrets_and_paths(text, rel_str, "$file"))
    return violations


def _import_killers(repo_root: Path) -> Any:
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    import killers

    return killers


def _cmd_doctor(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    checks: list[dict[str, Any]] = []

    py_ok = sys.version_info >= (3, 12)
    checks.append({
        "name": "python_version",
        "passed": py_ok,
        "detail": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    })

    stdlib_violations = _check_stdlib_only(root, dirs=("quark_cli", "killers"))
    checks.append({
        "name": "pure_stdlib_imports",
        "passed": len(stdlib_violations) == 0,
        "detail": "ok" if not stdlib_violations else "; ".join(stdlib_violations[:5]),
    })

    for spec_name in ("mq16.json", "tda_schema.json", "retired_2026_blacklist.json", "gateway_endpoints.json"):
        spec_path = root / "spec" / spec_name
        loaded = load_spec_json(spec_name, root)
        checks.append({
            "name": f"spec_{spec_name}",
            "passed": spec_path.is_file() and bool(loaded),
            "detail": str(spec_path.relative_to(root)) if spec_path.is_file() else "missing",
        })

    tda_dir = root / "spec" / "tda"
    tda_files = sorted(tda_dir.glob("TDA-*.json")) if tda_dir.is_dir() else []
    checks.append({
        "name": "tda_packs_30",
        "passed": len(tda_files) == 30,
        "detail": f"found {len(tda_files)}/30 TDA files",
    })

    killers_ok = False
    killers_detail = ""
    try:
        killers_mod = _import_killers(root)
        registry = getattr(killers_mod, "REGISTRY", {})
        missing = [slug for slug in EXPECTED_KILLER_SLUGS if slug not in registry]
        killers_ok = len(missing) == 0
        killers_detail = "all 5 killers registered" if killers_ok else f"missing: {missing}"
    except Exception as exc:
        killers_detail = f"import error: {exc}"
    checks.append({
        "name": "killers_registry",
        "passed": killers_ok,
        "detail": killers_detail,
    })

    endpoints = load_gateway_endpoints(root)
    checks.append({
        "name": "gateway_config",
        "passed": bool(endpoints.get("gateway_base_url")),
        "detail": endpoints.get("gateway_base_url", ""),
    })

    overall = all(c["passed"] for c in checks)
    report = {
        "passed": overall,
        "version": __version__,
        "checks": checks,
        "gateway_endpoints": endpoints,
    }
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
    else:
        for c in checks:
            tag = "PASS" if c["passed"] else "FAIL"
            print(f"[{tag}] {c['name']}: {c['detail']}")
        print(f"Overall doctor status: {'PASS' if overall else 'FAIL'}")
    return 0 if overall else 1


def _validate_mq16(repo_root: Path) -> dict[str, Any]:
    data = load_spec_json("mq16.json", repo_root)
    if not data:
        return {"passed": False, "error": "Missing or invalid spec/mq16.json"}
    axioms = data.get("axioms")
    expected_sha = data.get("axioms_sha256")
    if not isinstance(axioms, (list, dict)) or len(axioms) != 16:
        return {"passed": False, "error": f"Expected 16 axioms in spec/mq16.json, got {type(axioms).__name__}"}

    axiom_items = axioms if isinstance(axioms, list) else list(axioms.values())
    unfrozen = [
        item.get("id") or item.get("mq_id") or idx
        for idx, item in enumerate(axiom_items)
        if not isinstance(item, dict) or item.get("frozen") is not True
    ]
    if unfrozen:
        return {"passed": False, "error": f"Unfrozen axioms detected: {unfrozen}"}

    canonical = json.dumps(axioms, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    computed_sha = hashlib.sha256(canonical).hexdigest()
    if computed_sha != expected_sha:
        return {
            "passed": False,
            "error": f"axioms_sha256 mismatch: expected {expected_sha}, computed {computed_sha}",
        }
    return {"passed": True, "axioms_count": len(axioms), "axioms_sha256": computed_sha}


def _cmd_check(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    strict = bool(getattr(args, "strict", False))
    results: dict[str, Any] = {"strict": strict}
    failures: list[str] = []

    mq16_res = _validate_mq16(root)
    results["mq16"] = mq16_res
    if not mq16_res["passed"]:
        failures.append(f"mq16: {mq16_res.get('error')}")

    tda_dir = root / "spec" / "tda"
    tda_files = sorted(tda_dir.glob("TDA-*.json")) if tda_dir.is_dir() else []
    all_json = sorted(tda_dir.glob("*.json")) if tda_dir.is_dir() else []
    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []
    total_cost = 0
    for tda_file in tda_files:
        try:
            obj = json.loads(tda_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"tda_read:{tda_file.name}: {exc}")
            continue
        tid = str(obj.get("tda_id", ""))
        if tid in seen_ids:
            duplicate_ids.append(tid)
        seen_ids.add(tid)
        cost = obj.get("reference_build_cost_usd", 0)
        if isinstance(cost, (int, float)) and not isinstance(cost, bool):
            total_cost += int(cost)

    tda_ok = len(tda_files) == 30 and len(all_json) == 30 and not duplicate_ids and total_cost == 68100
    results["tda_inventory"] = {
        "passed": tda_ok,
        "count": len(tda_files),
        "unique_ids": len(seen_ids),
        "duplicate_ids": duplicate_ids,
        "total_reference_build_cost_usd": total_cost,
        "expected_total_usd": 68100,
    }
    if not tda_ok:
        failures.append(
            f"tda_inventory: count={len(tda_files)}/30, all_json={len(all_json)}, dups={duplicate_ids}, total=${total_cost} (expected $68100)"
        )

    lh100_res = run_lh100(tda_dir, repo_root=root)
    results["lh100"] = lh100_res
    if not lh100_res["passed"]:
        failures.append(f"lh100: {len(lh100_res['violations'])} violations")

    hygiene_violations = _scan_repo_hygiene(root)
    stdlib_violations = _check_stdlib_only(root, dirs=("quark_cli", "killers", "tests"))
    hygiene_ok = not hygiene_violations and not stdlib_violations
    results["hygiene"] = {
        "passed": hygiene_ok,
        "secret_or_path_violations": hygiene_violations,
        "stdlib_import_violations": stdlib_violations,
    }
    if not hygiene_ok:
        failures.append(
            f"hygiene: {len(hygiene_violations)} secret/path violations, {len(stdlib_violations)} import violations"
        )

    if strict:
        strict_issues: list[str] = []
        for req_file in ("LICENSE", "ROYALTY_PROTOCOL.md", "install.sh", ".github/workflows/lh100_pr_gate.yml"):
            if not (root / req_file).is_file():
                strict_issues.append(f"Missing required OSS file: {req_file}")
        install_sh = root / "install.sh"
        sh_bin = shutil.which("sh")
        if install_sh.is_file() and sh_bin:
            proc = subprocess.run([sh_bin, "-n", str(install_sh)], capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                strict_issues.append(f"sh -n install.sh failed: {proc.stderr.strip()}")
        try:
            killers_mod = _import_killers(root)
            for slug in EXPECTED_KILLER_SLUGS:
                if slug not in getattr(killers_mod, "REGISTRY", {}):
                    strict_issues.append(f"Missing killer in REGISTRY: {slug}")
                for kfile in ("README.md", "sample_input.json"):
                    if not (root / "killers" / slug / kfile).is_file():
                        strict_issues.append(f"Missing killers/{slug}/{kfile}")
        except Exception as exc:
            strict_issues.append(f"Failed importing killers: {exc}")

        results["strict_checks"] = {"passed": not strict_issues, "issues": strict_issues}
        if strict_issues:
            failures.extend(strict_issues)

    passed = len(failures) == 0
    results["passed"] = passed
    results["failures"] = failures

    if getattr(args, "json", False):
        print(json.dumps(results, indent=2))
    else:
        print(f"mq16.json: {'PASS' if mq16_res['passed'] else 'FAIL'}")
        print(f"TDA inventory: {len(tda_files)}/30 unique={len(seen_ids)} sum=${total_cost} ({'PASS' if tda_ok else 'FAIL'})")
        print(f"LH-100 gate: {lh100_res['checked_files']} files, {len(lh100_res['violations'])} violations ({'PASS' if lh100_res['passed'] else 'FAIL'})")
        print(f"Repo hygiene & stdlib: {'PASS' if hygiene_ok else 'FAIL'}")
        if strict:
            sc = results["strict_checks"]
            print(f"Strict OSS governance: {'PASS' if sc['passed'] else 'FAIL'}")
        if failures:
            for item in failures:
                print(f"  ERROR: {item}", file=sys.stderr)
    return 0 if passed else 1


def _cmd_kill(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    slug = args.slug
    if slug not in EXPECTED_KILLER_SLUGS:
        print(json.dumps({"error": f"Unknown killer slug: {slug}", "available": list(EXPECTED_KILLER_SLUGS)}), file=sys.stderr)
        return 1

    try:
        if args.input_json == "-":
            raw = sys.stdin.read()
        else:
            raw = Path(args.input_json).read_text(encoding="utf-8")
        payload = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": f"Failed to read input JSON: {exc}"}), file=sys.stderr)
        return 1

    if not isinstance(payload, dict):
        print(json.dumps({"error": "Killer input JSON must be an object"}), file=sys.stderr)
        return 1

    killers_mod = _import_killers(root)
    result = killers_mod.run_killer(slug, payload, upgrade_live=bool(args.upgrade_live))
    if args.pretty:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    return 0


def _cmd_lh100(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    summary = run_lh100(args.target, repo_root=root)
    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2))
    else:
        status = "PASS" if summary["passed"] else "FAIL"
        print(
            f"LH-100 {status}: checked={summary['checked_files']} files, "
            f"violations={len(summary['violations'])}, elapsed_ms={summary['elapsed_ms']}, "
            f"receipt={summary['sha256_receipt']}"
        )
        for v in summary["violations"]:
            print(f"  - [{v['rule']}] {v['file']} ({v['path']}): {v['message']}")
    return 0 if summary["passed"] else 1


def _probe_url(url: str, timeout: float) -> dict[str, Any]:
    """Probe an HTTP endpoint bypassing proxy env vars via ProxyHandler({})."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": f"quark-cli/{__version__}",
            "Accept": "application/json, text/plain, */*",
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            content_type = resp.headers.get("Content-Type", "")
            return {
                "url": url,
                "reachable": True,
                "status_code": int(status),
                "content_type": content_type,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            code = int(exc.code)
        finally:
            exc.close()
        return {
            "url": url,
            "reachable": code < 500,
            "status_code": code,
            "content_type": "",
            "error": f"HTTP {code}",
        }
    except Exception as exc:
        return {
            "url": url,
            "reachable": False,
            "status_code": None,
            "content_type": "",
            "error": str(exc),
        }


def _cmd_route(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    endpoints = load_gateway_endpoints(root)
    target_map = {
        "mcp": endpoints["mcp_url"],
        "llms": endpoints["llms_txt_url"],
        "crucible": endpoints["crucible_url"],
    }

    selected = ["mcp", "llms", "crucible"] if args.endpoint == "all" else [args.endpoint]
    output: dict[str, Any] = {
        "protocol": endpoints["protocol"],
        "repo_url": endpoints["repo_url"],
        "gateway_base_url": endpoints["gateway_base_url"],
        "mcp_url": endpoints["mcp_url"],
        "llms_txt_url": endpoints["llms_txt_url"],
        "crucible_url": endpoints["crucible_url"],
        "handoff_synced": endpoints["handoff_synced"],
        "handoff_source": endpoints["handoff_source"],
        "selected_endpoints": {key: target_map[key] for key in selected},
    }

    exit_code = 0
    if args.probe:
        probes = {key: _probe_url(target_map[key], float(args.timeout)) for key in selected}
        output["probes"] = probes
        if not all(item["reachable"] for item in probes.values()):
            exit_code = 1

    print(json.dumps(output, indent=2))
    return exit_code


def _cmd_mcp(args: argparse.Namespace) -> int:
    del args
    return serve_stdio()


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level ArgumentParser for `quark` CLI."""
    parser = argparse.ArgumentParser(
        prog="quark",
        description="Quark-Protocol (QXP v1.0) CLI: offline SaaS killers, LH-100 PR gate, and MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"quark {__version__} (QXP/1.0)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_doctor = subparsers.add_parser("doctor", help="Verify local Python, stdlib-only compliance, specs, and killers.")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON report.")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_check = subparsers.add_parser("check", help="Validate mq16 SHA-256, 30 TDAs ($68,100), LH-100, and hygiene.")
    p_check.add_argument("--strict", action="store_true", help="Include strict OSS governance file checks.")
    p_check.add_argument("--json", action="store_true", help="Emit JSON report.")
    p_check.set_defaults(func=_cmd_check)

    p_kill = subparsers.add_parser("kill", help="Run one of the 5 offline SaaS-killer tools.")
    p_kill.add_argument("slug", choices=EXPECTED_KILLER_SLUGS, help="Killer slug.")
    p_kill.add_argument("input_json", help="Path to JSON input payload (or '-' for stdin).")
    p_kill.add_argument("--upgrade-live", action="store_true", help="Include Sovereign Live Gateway pointers.")
    p_kill.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_kill.set_defaults(func=_cmd_kill)

    p_lh100 = subparsers.add_parser("lh100", help="Run LH-100 Anti-Second-Gen-Glue & Constitutional PR Gate.")
    p_lh100.add_argument("target", help="TDA JSON file or directory to inspect.")
    p_lh100.add_argument("--json", action="store_true", help="Emit deterministic JSON summary.")
    p_lh100.set_defaults(func=_cmd_lh100)

    p_route = subparsers.add_parser("route", help="Inspect or probe Sovereign Live Gateway endpoints.")
    p_route.add_argument("--probe", action="store_true", help="Actively probe selected endpoints (proxy-stripped).")
    p_route.add_argument(
        "--endpoint",
        choices=("all", "mcp", "llms", "crucible"),
        default="all",
        help="Endpoint(s) to display or probe.",
    )
    p_route.add_argument("--timeout", type=float, default=8.0, help="HTTP probe timeout in seconds.")
    p_route.add_argument("--json", action="store_true", help="Emit JSON output (default).")
    p_route.set_defaults(func=_cmd_route)

    p_mcp = subparsers.add_parser("mcp", help="Start stdio JSON-RPC 2.0 MCP server.")
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
