"""Command-line interface for Quark-Protocol (QXP/1.0)."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
import tomllib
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

EXCLUDED_HYGIENE_DIRS: frozenset[str] = frozenset({".git", "__pycache__", "market_submissions", "build", "dist"})
EXCLUDED_HYGIENE_ROOT_FILES: frozenset[str] = frozenset({"publish_receipts.json"})
FORBIDDEN_SECRET_FILENAMES: frozenset[str] = frozenset({
    ".env",
    ".env.local",
    ".env.production",
    "vault.key",
    "vault.enc",
    "bootstrap_keys.json",
})


def _is_excluded_hygiene_path(rel: Path) -> bool:
    """Return True when a repo-relative path belongs to gitignored build/local dirs."""
    if any(part in EXCLUDED_HYGIENE_DIRS or part.endswith(".egg-info") for part in rel.parts):
        return True
    if len(rel.parts) == 1 and rel.name in EXCLUDED_HYGIENE_ROOT_FILES:
        return True
    return False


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
        if _is_excluded_hygiene_path(rel):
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
    stdlib_dirs: tuple[str, ...] = ("quark_cli", "killers", "tests", "examples") if (root / "examples").is_dir() else ("quark_cli", "killers", "tests")
    stdlib_violations = _check_stdlib_only(root, dirs=stdlib_dirs)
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
        for req_file in (
            "LICENSE",
            "ROYALTY_PROTOCOL.md",
            "install.sh",
            "pyproject.toml",
            "server.json",
            "glama.json",
            "examples/verify_all_5_killers.py",
            "benchmarks/BENCHMARK_REPORT.md",
            ".github/workflows/lh100_pr_gate.yml",
        ):
            if not (root / req_file).is_file():
                strict_issues.append(f"Missing required OSS file: {req_file}")

        pyproject_path = root / "pyproject.toml"
        if pyproject_path.is_file():
            try:
                parsed_toml = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
                proj = parsed_toml.get("project", {})
                if proj.get("name") != "quark-protocol" or proj.get("dependencies") != []:
                    strict_issues.append("pyproject.toml must declare name='quark-protocol' and dependencies=[]")
            except (OSError, tomllib.TOMLDecodeError) as exc:
                strict_issues.append(f"Invalid pyproject.toml: {exc}")

        for meta_json in ("server.json", "glama.json"):
            meta_path = root / meta_json
            if meta_path.is_file():
                try:
                    loaded_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    if not isinstance(loaded_meta, dict):
                        strict_issues.append(f"{meta_json} must be a JSON object")
                except (OSError, json.JSONDecodeError) as exc:
                    strict_issues.append(f"Invalid {meta_json}: {exc}")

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


def _fetch_json_url(url: str, timeout: float) -> dict[str, Any]:
    """GET a JSON endpoint bypassing proxy env vars via ProxyHandler({})."""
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
            status = int(getattr(resp, "status", None) or resp.getcode())
            raw_body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                return {
                    "url": url,
                    "ok": False,
                    "status_code": status,
                    "error": f"Invalid JSON response: {exc}",
                }
            return {
                "url": url,
                "ok": 200 <= status < 300,
                "status_code": status,
                "data": parsed,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            code = int(exc.code)
        finally:
            exc.close()
        return {
            "url": url,
            "ok": False,
            "status_code": code,
            "error": f"HTTP {code}",
        }
    except Exception as exc:
        return {
            "url": url,
            "ok": False,
            "status_code": None,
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
        "proof_graph_url": endpoints["proof_graph_url"],
        "proof_graph_api_url": endpoints["proof_graph_api_url"],
        "protocols_url": endpoints["protocols_url"],
        "crucible_bounties_url": endpoints["crucible_bounties_url"],
        "handoff_synced": endpoints["handoff_synced"],
        "handoff_source": endpoints["handoff_source"],
        "selected_endpoints": {key: target_map[key] for key in selected},
    }
    if "v2_op_routes" in endpoints:
        output["v2_op_routes"] = endpoints["v2_op_routes"]

    exit_code = 0
    if args.probe:
        probes = {key: _probe_url(target_map[key], float(args.timeout)) for key in selected}
        output["probes"] = probes
        if not all(item["reachable"] for item in probes.values()):
            exit_code = 1

    print(json.dumps(output, indent=2))
    return exit_code


_UPL_SUMMARY_NOTICE = (
    "Not legal/tax/broker advice; informational engineering parameters and pre-audit previews only."
)
_DEFAULT_INDEPENDENT_NOTICE = (
    "Independent alternative; not affiliated with or endorsed by Zonos, FOSSA, Castellum.AI, Avalara, or OneTrust."
)

_CRUCIBLE_KEYWORD_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...], str | None], ...] = (
    (("zonos", "dutyslice", "de minimis", "deminimis", "landed", "vat", "ddp"), ("TDA-02A", "TDA-19A"), "dutyslice"),
    (("fossa", "cleansbom", "sbom", "spdx", "cyclonedx", "license", "agpl", "copyleft"), ("TDA-03C", "TDA-01B", "TDA-14B"), "cleansbom"),
    (("castellum", "clearscreen", "ofac", "sanctions", "lei", "vlei", "kyb", "aml", "tin", "fcra"), ("TDA-04A", "TDA-01A"), "clearscreen"),
    (("avalara", "tariffguard", "hts", "tariff", "eruling", "customs", "drawback", "origin"), ("TDA-02A", "TDA-08C", "TDA-19A"), "tariffguard"),
    (("onetrust", "privacysbom", "privacy", "hipaa", "gdpr", "pii", "phi", "pci"), ("TDA-12C", "TDA-04A", "TDA-16A"), "privacysbom"),
    (("treasury", "tbill", "t-bill", "factoring", "credit", "sweep"), ("TDA-07A", "TDA-07B", "TDA-05A"), None),
    (("tax", "sbir", "cbam", "irs", "6418", "r&d"), ("TDA-08B", "TDA-08C", "TDA-06C"), None),
    (("escrow", "daca", "ucc", "lockbox", "bounty", "crucible"), ("TDA-14A", "TDA-14B"), None),
    (("insur", "mga", "coi", "surety", "quarantine", "reserve"), ("TDA-13A", "TDA-15C"), None),
    (("hardware", "lab", "plc", "sensor", "instrument", "enf", "z-prime"), ("TDA-09A", "TDA-09B", "TDA-10A"), None),
    (("manufactur", "cgmp", "cloud lab", "mpw", "rfq", "moq"), ("TDA-17A", "TDA-17B", "TDA-17C"), None),
    (("ship", "freight", "lcl", "nvocc", "lithium", "battery", "logistics"), ("TDA-19A", "TDA-16A"), None),
    (("review", "legal", "lawyer", "cpa", "broker", "notary", "apostille"), ("TDA-03A", "TDA-03C", "TDA-16A"), None),
    (("payment", "fbo", "mor", "stripe", "paddle", "clearing", "royalty", "split"), ("TDA-05A", "TDA-05B", "TDA-06A", "TDA-06B", "TDA-06C"), None),
    (("witness", "c2pa", "oracle", "inspection", "canary"), ("TDA-10B", "TDA-10A"), None),
    (("entity", "llc", "formation", "incorporat", "compliance"), ("TDA-01A", "TDA-01B", "TDA-01C"), None),
)


def _cmd_proof_graph(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    endpoints = load_gateway_endpoints(root)
    base_url = endpoints["gateway_base_url"]
    api_url = endpoints["proof_graph_api_url"]

    payload: dict[str, Any] = {
        "title": "Quark-Protocol Reality Proof Graph (Outcome-Trust Ledger)",
        "protocol": endpoints["protocol"],
        "mode": "live" if args.live else "offline_spec",
        "endpoints": {
            "html_url": endpoints["proof_graph_url"],
            "api_url": api_url,
            "verify_url_template": f"{base_url}/v1/proof-graph/verify?sha256=<64-hex>",
        },
        "explanation": (
            "Reality Proof Graph records cryptographically verifiable outcome-trust events "
            "across physical hardware signing, field witnessing, licensed blind review, and "
            "objective-receipt escrow rather than relying on uptime or ping latency alone."
        ),
        "comparison_vs_latency_directories": {
            "latency_only_directories": "Measure HTTP reachability and response timing without verifying compliance or physical settlement outcomes.",
            "reality_proof_graph": "Links deterministic SHA-256 receipts to V2-OP-09 read-only hardware binary hashes, V2-OP-10 C2PA field witnesses, M-RCP-35 Tier-A golden traps, and V2-OP-14 escrow lockbox triggers.",
        },
        "verification_sources": [
            "V2-OP-09: Read-only ATECC608B/TPM instrument binary SHA-256 + mains ENF phase correlation (0 PLC writeback)",
            "V2-OP-10: Phone-as-Oracle hardware C2PA field witness manifests (faces/plates blurred)",
            "M-RCP-35: Outcome-decoupled Tier-A blind review verdicts with 5% golden-trap calibration",
            "V2-OP-14: Objective-receipt Escrow.com / bank DACA release attestation",
            "LH-100: Pure-static TDA schema and anti-second-gen-glue SHA-256 verification",
        ],
        "invariants": {
            "platform_custody_usd": 0.0,
            "hardware_writeback": 0,
            "golden_trap_rate_pct": 5,
            "blind_overlap_pct": 15,
        },
        "upl_disclaimer": _UPL_SUMMARY_NOTICE,
        "independent_alternative_notice": _DEFAULT_INDEPENDENT_NOTICE,
    }

    exit_code = 0
    if args.live:
        live_res = _fetch_json_url(api_url, float(args.timeout))
        payload["live_fetch"] = live_res
        if not live_res["ok"]:
            exit_code = 1

    print(json.dumps(payload, indent=2))
    return exit_code


def _cmd_protocols(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    endpoints = load_gateway_endpoints(root)
    base_url = endpoints["gateway_base_url"]
    leaderboard_url = f"{base_url}/v1/protocols/royalty/leaderboard"
    tickets_url = f"{base_url}/v1/protocols/tier-a/tickets"
    witnesses_url = f"{base_url}/v1/protocols/phone-oracle/witnesses"

    payload: dict[str, Any] = {
        "title": "Quark-Protocol Open Trust & Settlement Protocols",
        "protocol": endpoints["protocol"],
        "mode": "live" if args.live else "offline_spec",
        "endpoints": {
            "html_url": endpoints["protocols_url"],
            "royalty_leaderboard_url": leaderboard_url,
            "tier_a_tickets_url": tickets_url,
            "phone_oracle_witnesses_url": witnesses_url,
        },
        "protocols": {
            "M-RCP-07": {
                "name": "20% Maintainer Source-Split Royalty Protocol",
                "tda_anchor": "TDA-06C",
                "maintainer_share_pct": 20,
                "platform_custody_usd": 0.0,
                "settlement_rail": "bank_as_record_fbo_mor_x402_source_split",
                "tax_compliance": [
                    "IRS IRIS Form 1042-S / W-8BEN-E (30% statutory withholding if missing)",
                    "45-day IRS IRIS Transmitter Control Code (TCC) lead time; IRS FIRE retired & banned",
                ],
                "spec_doc": "ROYALTY_PROTOCOL.md",
            },
            "M-RCP-35": {
                "name": "Tier-A Outcome-Decoupled Blind Review Protocol",
                "v2_op": "V2-OP-03",
                "tda_anchors": ["TDA-03A", "TDA-03C"],
                "outcome_decoupling": "Fixed review fee paid 100% identically on APPROVE, REJECT, or NEEDS_INFO; contingent approval fees prohibited",
                "golden_trap_rate_pct": 5,
                "blind_overlap_pct": 15,
                "right_to_decline": "100% unconditional free refusal (DECLINED_NO_PENALTY); CA AB 5 / W-2 EOR guard for fixed-shift teleop/apprentices",
                "spec_doc": "docs/TIER_A_BLIND_REVIEW_PROTOCOL.md",
            },
            "V2-OP-10": {
                "name": "Phone-as-Oracle Hardware C2PA Witnessing",
                "tda_anchor": "TDA-10B",
                "payout_range_usd": [5, 50],
                "canary_probe_usd": 1,
                "mystery_audit_usd": 50,
                "platform_custody_usd": 0.0,
                "constraints": [
                    "Hardware-backed C2PA signature + 15s randomized challenge + ENF phase correlation",
                    "Mandatory on-device bystander face and vehicle plate blurring",
                    "0.1s rejection on 1-bit signature break; zero OTP/SIM resale or proxy KYC",
                ],
                "spec_doc": "docs/PHONE_AS_ORACLE_C2PA_SPEC.md",
            },
        },
        "upl_disclaimer": _UPL_SUMMARY_NOTICE,
        "independent_alternative_notice": _DEFAULT_INDEPENDENT_NOTICE,
    }

    exit_code = 0
    if args.live:
        lb_res = _fetch_json_url(leaderboard_url, float(args.timeout))
        tickets_res = _fetch_json_url(tickets_url, float(args.timeout))
        payload["live_fetch"] = {
            "royalty_leaderboard": lb_res,
            "tier_a_tickets": tickets_res,
        }
        if not (lb_res["ok"] and tickets_res["ok"]):
            exit_code = 1

    print(json.dumps(payload, indent=2))
    return exit_code


def _cmd_crucible_preview(args: argparse.Namespace) -> int:
    root = resolve_repo_root()
    saas_name = str(args.saas_name).strip()
    if not saas_name:
        print(json.dumps({"error": "saas_name must be non-empty"}), file=sys.stderr)
        return 1

    monthly_usd = float(args.monthly_usd)
    if math.isnan(monthly_usd) or math.isinf(monthly_usd) or monthly_usd <= 0:
        print(json.dumps({"error": "--monthly-usd must be a positive finite number"}), file=sys.stderr)
        return 1

    category = str(args.category or "general").strip()
    query_blob = f"{saas_name} {category}".lower()
    query_tokens = {tok for tok in re.findall(r"[a-z0-9]+", query_blob) if len(tok) >= 2}

    tda_scores: dict[str, int] = {}
    matched_killers: list[str] = []
    for keywords, tda_ids, killer_slug in _CRUCIBLE_KEYWORD_RULES:
        if any(kw in query_blob for kw in keywords):
            for idx, tid in enumerate(tda_ids):
                tda_scores[tid] = tda_scores.get(tid, 0) + (20 - idx * 3)
            if killer_slug and killer_slug not in matched_killers:
                matched_killers.append(killer_slug)

    tda_dir = root / "spec" / "tda"
    candidates: list[tuple[int, str, dict[str, Any]]] = []
    for tda_path in sorted(tda_dir.glob("TDA-*.json")):
        obj = json.loads(tda_path.read_text(encoding="utf-8"))
        tid = str(obj["tda_id"])
        score = tda_scores.get(tid, 0)
        haystack = " ".join([
            tid.lower(),
            str(obj.get("name", "")).lower(),
            str(obj.get("v2_op", "")).lower(),
            str(obj.get("provenance", {}).get("super_route", "")).lower(),
        ])
        for tok in query_tokens:
            if tok in haystack:
                score += 4
        candidates.append((score, tid, obj))

    # Deterministic fallback defaults when a generic SaaS name has zero direct matches.
    if all(score == 0 for score, _, _ in candidates):
        defaults = {"TDA-14B": 15, "TDA-05B": 10, "TDA-06A": 8}
        candidates = [(defaults.get(tid, 0), tid, obj) for _, tid, obj in candidates]

    candidates.sort(key=lambda item: (-item[0], item[1]))
    top_candidates = [
        {
            "tda_id": tid,
            "name": obj["name"],
            "generation": obj["generation"],
            "v2_op": obj["v2_op"],
            "super_route": obj.get("provenance", {}).get("super_route", ""),
            "reference_build_cost_usd": obj["reference_build_cost_usd"],
            "match_score": score,
        }
        for score, tid, obj in candidates[:3]
    ]

    crucible_price_usd = 49.0
    annual_usd = round(monthly_usd * 12.0, 2)
    monthly_ratio = round(monthly_usd / crucible_price_usd, 2)
    annual_ratio = round(annual_usd / crucible_price_usd, 2)
    pct_of_annual = round((crucible_price_usd / annual_usd) * 100.0, 2)
    year1_savings = round(max(0.0, annual_usd - crucible_price_usd), 2)
    payback_months = round(crucible_price_usd / monthly_usd, 2)

    endpoints = load_gateway_endpoints(root)
    offline_killers = [
        {
            "slug": slug,
            "offline_price_usd": 0.0,
            "cli_command": f"quark kill {slug} killers/{slug}/sample_input.json --pretty",
        }
        for slug in matched_killers
    ]

    core = {
        "preview_type": "clean_room_static_crucible_preview",
        "saas_name": saas_name,
        "category": category,
        "payment_status": "LOCAL_PREVIEW_ONLY",
        "platform_custody_usd": 0.0,
        "incumbent_pricing": {
            "monthly_usd": round(monthly_usd, 2),
            "annual_usd": annual_usd,
        },
        "crucible_economics": {
            "live_crucible_price_usd": crucible_price_usd,
            "live_crucible_url": endpoints["crucible_url"],
            "monthly_to_crucible_ratio_x": monthly_ratio,
            "annual_to_crucible_ratio_x": annual_ratio,
            "crucible_pct_of_annual_spend": pct_of_annual,
            "estimated_year1_savings_vs_crucible_usd": year1_savings,
            "payback_months_at_49_crucible": payback_months,
        },
        "candidate_tdas": top_candidates,
        "matching_offline_killers": offline_killers,
        "upl_disclaimer": _UPL_SUMMARY_NOTICE,
        "independent_alternative_notice": f"Independent alternative; not affiliated with or endorsed by {saas_name}.",
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    core["sha256_receipt"] = hashlib.sha256(canonical).hexdigest()

    if args.pretty:
        print(json.dumps(core, indent=2, sort_keys=True))
    else:
        print(json.dumps(core, separators=(",", ":"), sort_keys=True))
    return 0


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

    p_pg = subparsers.add_parser("proof-graph", help="Explain Reality Proof Graph or fetch live /v1/proof-graph.")
    p_pg.add_argument("--live", action="store_true", help="Fetch live /v1/proof-graph via ProxyHandler({}).")
    p_pg.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds for --live.")
    p_pg.add_argument("--json", action="store_true", help="Emit JSON output (default).")
    p_pg.set_defaults(func=_cmd_proof_graph)

    p_proto = subparsers.add_parser(
        "protocols",
        help="Summarize M-RCP-07, M-RCP-35, and V2-OP-10 or fetch live protocol telemetry.",
    )
    p_proto.add_argument("--live", action="store_true", help="Fetch live royalty leaderboard & Tier-A tickets.")
    p_proto.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds for --live.")
    p_proto.add_argument("--json", action="store_true", help="Emit JSON output (default).")
    p_proto.set_defaults(func=_cmd_protocols)

    p_cp = subparsers.add_parser(
        "crucible-preview",
        help="Local clean-room static TDA candidate preview & cost compression vs $49 live crucible.",
    )
    p_cp.add_argument("saas_name", help="Incumbent SaaS product name (e.g. Zonos, FOSSA, Avalara).")
    p_cp.add_argument("--monthly-usd", type=float, required=True, help="Current incumbent monthly spend in USD (>0).")
    p_cp.add_argument("--category", default="general", help="Optional compliance/trade category hint.")
    p_cp.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p_cp.set_defaults(func=_cmd_crucible_preview)

    p_mcp = subparsers.add_parser("mcp", help="Start stdio JSON-RPC 2.0 MCP server.")
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
