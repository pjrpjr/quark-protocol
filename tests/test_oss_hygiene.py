"""OSS release hygiene, spec integrity, and anti-leak gate tests.

Runnable in isolated mode with warnings as errors:
    python3 -I -B -W error tests/test_oss_hygiene.py -v
    python3 -I -B -W error -m unittest discover -s tests -t . -v
"""

from __future__ import annotations

import ast
import copy
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

EXCLUDED_DIR_NAMES = frozenset({".git", "__pycache__", "market_submissions", "build", "dist"})
EXCLUDED_ROOT_FILES = frozenset({"publish_receipts.json"})

FORBIDDEN_SECRET_FILENAMES = frozenset({
    ".env",
    ".env.local",
    ".env.production",
    "vault.key",
    "vault.enc",
    "bootstrap_keys.json",
})


def _build_secret_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Construct secret/token/cookie regexes via concatenation to avoid self-hits."""
    return [
        ("github_classic_token", re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9_]{12,}")),
        ("github_fine_pat", re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}")),
        ("stripe_or_secret_key", re.compile(r"\b" + "s" + r"k_(?:live|test)_[A-Za-z0-9]{10,}")),
        ("restricted_key", re.compile(r"\b" + "r" + r"k_(?:live|test)_[A-Za-z0-9]{10,}")),
        ("publishable_live_key", re.compile(r"\b" + "p" + r"k_live_[A-Za-z0-9]{10,}")),
        ("bazaar_key", re.compile(r"\b" + "s" + r"k2_[A-Za-z0-9_-]{10,}")),
        (
            "prefixed_api_key",
            re.compile(r"(?<![A-Za-z0-9_-])" + "s" + r"k-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}"),
        ),
        ("aws_access_key", re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b")),
        ("aws_session_key", re.compile(r"\b" + "AS" + r"IA[0-9A-Z]{16}\b")),
        ("google_api_key", re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{35}\b")),
        ("slack_token", re.compile(r"\b" + "xo" + r"[abprs]-[0-9A-Za-z-]{10,}")),
        ("hf_token", re.compile(r"\b" + "h" + r"f_[A-Za-z0-9]{20,}")),
        ("groq_token", re.compile(r"\b" + "gs" + r"k_[A-Za-z0-9]{20,}")),
        ("npm_token", re.compile(r"\b" + "np" + r"m_[A-Za-z0-9]{20,}")),
        ("pypi_token", re.compile(r"\b" + "py" + r"pi-AgEI[A-Za-z0-9_-]{20,}")),
        (
            "pem_private_key",
            re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?" + "PRIVATE KEY-----"),
        ),
        (
            "jwt_token",
            re.compile(r"\b" + "ey" + r"J[A-Za-z0-9_-]{10,}\." + "ey" + r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        ),
        (
            "bearer_auth_header",
            re.compile(r"(?i)" + "autho" + r"rization\s*:\s*bearer\s+[A-Za-z0-9._-]{16,}"),
        ),
        (
            "cookie_header_value",
            re.compile(
                r"(?i)(?:set-" + "cook" + r"ie|cook" + r"ie)\s*:\s*[^;\r\n]{0,80}"
                r"(?:session|token|auth|sid|cf_clearance|jwt)=[^;\s]{8,}"
            ),
        ),
        (
            "named_cookie_secret",
            re.compile(
                r"(?i)\b(?:" + "cf_" + r"clearance|" + "__Sec" + r"ure-[A-Za-z0-9_-]+|"
                + "session" + r"_id)\s*=\s*[A-Za-z0-9._~+/-]{16,}"
            ),
        ),
        ("basic_auth_url", re.compile(r"https?://[^/\s:@]+:[^/\s:@]{4,}@[A-Za-z0-9.-]+")),
    ]


SECRET_PATTERNS = _build_secret_patterns()
MAC_USER_PREFIX = "/" + "Users/"
LINUX_HOME_PREFIX = "/" + "home/"
WIN_USER_BACKSLASH = "C:\\" + "Users\\"
WIN_USER_SLASH = "C:/" + "Users/"
URL_HOST_PREFIX_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?(?=" + "/" + "home/)")

EXPECTED_TDA_COSTS: dict[str, int] = {
    # Gen 0 (6 = $13,600)
    "TDA-01A": 2200,
    "TDA-05B": 2200,
    "TDA-06A": 2400,
    "TDA-06B": 2300,
    "TDA-10B": 2400,
    "TDA-16A": 2100,
    # Gen 1 (10 = $22,700)
    "TDA-02A": 2600,
    "TDA-05A": 2400,
    "TDA-06C": 1700,
    "TDA-07A": 2000,
    "TDA-08B": 2400,
    "TDA-09B": 2500,
    "TDA-14B": 2200,
    "TDA-15C": 1900,
    "TDA-17B": 2600,
    "TDA-17C": 2400,
    # Gen 2 (8 = $18,200)
    "TDA-03A": 2400,
    "TDA-03C": 2100,
    "TDA-09A": 2200,
    "TDA-10A": 2300,
    "TDA-12C": 2200,
    "TDA-13A": 2400,
    "TDA-14A": 2100,
    "TDA-17A": 2500,
    # Gen 3 (6 = $13,600)
    "TDA-01B": 2400,
    "TDA-01C": 1800,
    "TDA-04A": 2300,
    "TDA-07B": 2300,
    "TDA-08C": 2100,
    "TDA-19A": 2700,
}

EXPECTED_KILLERS: dict[str, str] = {
    "dutyslice": "zonos.com",
    "cleansbom": "fossa.com",
    "clearscreen": "castellum.ai",
    "tariffguard": "avalara.com",
    "privacysbom": "onetrust.com",
}


def _iter_scanned_repo_files() -> list[Path]:
    """Return every file in REPO_ROOT excluding git, caches, and private market receipts."""
    files: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(REPO_ROOT)
        if any(part in EXCLUDED_DIR_NAMES or part.endswith(".egg-info") for part in rel.parts):
            continue
        if len(rel.parts) == 1 and rel.name in EXCLUDED_ROOT_FILES:
            continue
        files.append(path)
    return files


def _run_lh100(target: Path) -> subprocess.CompletedProcess[str]:
    """Run quark_cli lh100 in isolated environment mode with warnings as errors."""
    return subprocess.run(
        [sys.executable, "-E", "-s", "-B", "-W", "error", "-m", "quark_cli", "lh100", str(target), "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


class TestOssHygiene(unittest.TestCase):
    """Hygiene, stdlib-only, spec, killer, and licensing checks for the public repo."""

    def test_no_leaked_secrets_or_forbidden_files(self) -> None:
        violations: list[str] = []
        for path in _iter_scanned_repo_files():
            rel_str = path.relative_to(REPO_ROOT).as_posix()
            if path.name in FORBIDDEN_SECRET_FILENAMES:
                violations.append(f"{rel_str}: forbidden secret filename {path.name}")
                continue
            text = path.read_bytes().decode("utf-8", errors="replace")
            for label, pattern in SECRET_PATTERNS:
                match = pattern.search(text)
                if match:
                    violations.append(f"{rel_str}: matched {label}")
        self.assertEqual(violations, [], "Secret scan failed:\n" + "\n".join(violations))

    def test_no_hardcoded_user_home_paths(self) -> None:
        violations: list[str] = []
        for path in _iter_scanned_repo_files():
            rel_str = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_bytes().decode("utf-8", errors="replace")
            if MAC_USER_PREFIX in text:
                violations.append(f"{rel_str}: contains macOS home path prefix")
            if WIN_USER_BACKSLASH in text or WIN_USER_SLASH in text:
                violations.append(f"{rel_str}: contains Windows home path prefix")
            stripped = URL_HOST_PREFIX_RE.sub("", text)
            if LINUX_HOME_PREFIX in stripped:
                violations.append(f"{rel_str}: contains Linux home path prefix")
        self.assertEqual(violations, [], "User path scan failed:\n" + "\n".join(violations))

    def test_zero_third_party_imports_via_ast(self) -> None:
        local_packages: set[str] = {"killers", "quark_cli", "tests"}
        for entry in REPO_ROOT.iterdir():
            if entry.is_dir() and (entry / "__init__.py").is_file():
                local_packages.add(entry.name)
            elif entry.is_file() and entry.suffix == ".py":
                local_packages.add(entry.stem)

        allowed_modules = set(sys.stdlib_module_names) | set(sys.builtin_module_names) | local_packages
        violations: list[str] = []

        for pkg_dir_name in ("killers", "quark_cli", "tests", "examples"):
            pkg_dir = REPO_ROOT / pkg_dir_name
            self.assertTrue(pkg_dir.is_dir(), f"Missing required Python directory: {pkg_dir_name}/")
            for py_file in sorted(pkg_dir.rglob("*.py")):
                if "__pycache__" in py_file.parts:
                    continue
                rel = py_file.relative_to(REPO_ROOT)
                source = py_file.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=rel.as_posix())
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            if top not in allowed_modules:
                                violations.append(f"{rel.as_posix()}:{node.lineno}: disallowed import '{alias.name}'")
                    elif isinstance(node, ast.ImportFrom):
                        if node.level > 0:
                            if node.level > len(rel.parts) - 1:
                                violations.append(f"{rel.as_posix()}:{node.lineno}: relative import escapes repo")
                            continue
                        if node.module:
                            top = node.module.split(".")[0]
                            if top not in allowed_modules:
                                violations.append(f"{rel.as_posix()}:{node.lineno}: disallowed from-import '{node.module}'")

        self.assertEqual(violations, [], "Third-party import violations:\n" + "\n".join(violations))

    def test_exact_30_tdas_sum_68100_and_pass_lh100(self) -> None:
        tda_dir = REPO_ROOT / "spec" / "tda"
        self.assertTrue(tda_dir.is_dir(), "Missing spec/tda/ directory")
        tda_files = sorted(tda_dir.glob("TDA-*.json"))
        all_json = sorted(tda_dir.glob("*.json"))
        self.assertEqual(len(tda_files), 30, f"Expected 30 TDA-*.json files, found {len(tda_files)}")
        self.assertEqual(len(all_json), 30, "Unexpected non-TDA JSON files in spec/tda/")

        seen_ids: dict[str, int] = {}
        for tda_path in tda_files:
            data = json.loads(tda_path.read_text(encoding="utf-8"))
            tda_id = data["tda_id"]
            cost = data["reference_build_cost_usd"]
            self.assertNotIn(tda_id, seen_ids, f"Duplicate TDA ID: {tda_id}")
            seen_ids[tda_id] = cost
            self.assertEqual(data["royalty_split"]["maintainer_share_pct"], 20, tda_id)
            self.assertEqual(data["royalty_split"]["platform_fund_custody_usd"], 0, tda_id)
            self.assertIs(data["pillar_dependencies"]["waivable"], False, tda_id)

        self.assertEqual(set(seen_ids.keys()), set(EXPECTED_TDA_COSTS.keys()))
        self.assertEqual(seen_ids, EXPECTED_TDA_COSTS)
        self.assertEqual(sum(seen_ids.values()), 68100)

        proc = _run_lh100(tda_dir)
        self.assertEqual(proc.returncode, 0, f"LH-100 rejected valid spec/tda/:\n{proc.stdout}\n{proc.stderr}")

    def test_synthetic_malicious_tdas_rejected_by_lh100(self) -> None:
        base_path = REPO_ROOT / "spec" / "tda" / "TDA-01A.json"
        self.assertTrue(base_path.is_file(), "Missing spec/tda/TDA-01A.json for fixture base")
        base_tda = json.loads(base_path.read_text(encoding="utf-8"))

        malicious_cases: dict[str, dict[str, object]] = {}

        case_glue = copy.deepcopy(base_tda)
        case_glue["state_machine"] = {"states": ["start", "done"]}
        malicious_cases["forbidden_glue_key"] = case_glue

        case_exec = copy.deepcopy(base_tda)
        case_exec["static_parameters"] = {"payload": "def " + "malicious(): exec('1')"}
        malicious_cases["embedded_python_exec"] = case_exec

        case_retired = copy.deepcopy(base_tda)
        case_retired["official_portals"] = ["IRS FIRE", "Lemon Squeezy"]
        malicious_cases["retired_2026_portals"] = case_retired

        case_custody = copy.deepcopy(base_tda)
        case_custody["royalty_split"]["platform_fund_custody_usd"] = 500
        malicious_cases["nonzero_custody"] = case_custody

        case_waived = copy.deepcopy(base_tda)
        case_waived["pillar_dependencies"]["waivable"] = True
        malicious_cases["waived_pillar"] = case_waived

        case_secret = copy.deepcopy(base_tda)
        case_secret["static_parameters"] = {"token": "s" + "k_live_FAKE9876543210"}
        malicious_cases["leaked_secret_token"] = case_secret

        case_home = copy.deepcopy(base_tda)
        case_home["static_parameters"] = {"local_path": MAC_USER_PREFIX + "alice/vault"}
        malicious_cases["leaked_user_path"] = case_home

        case_upl = copy.deepcopy(base_tda)
        case_upl["upl_disclaimer"] = ""
        malicious_cases["missing_upl"] = case_upl

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            for name, payload in malicious_cases.items():
                fixture_path = tmp_path / f"{name}.json"
                fixture_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                proc = _run_lh100(fixture_path)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"LH-100 failed to reject malicious fixture '{name}':\n{proc.stdout}\n{proc.stderr}",
                )

    def test_all_5_killers_docs_pricing_upl_and_independence_notice(self) -> None:
        import killers

        self.assertEqual(set(killers.REGISTRY.keys()), set(EXPECTED_KILLERS.keys()))
        notice_prefix = "Independent alternative; not affiliated with or endorsed by"
        upl_keywords = ("not legal", "legal advice", "upl", "not an attorney", "non-attorney", "informational")

        for slug, pricing_domain in EXPECTED_KILLERS.items():
            killer_dir = REPO_ROOT / "killers" / slug
            readme_path = killer_dir / "README.md"
            sample_path = killer_dir / "sample_input.json"
            self.assertTrue(readme_path.is_file(), f"Missing {slug}/README.md")
            self.assertTrue(sample_path.is_file(), f"Missing {slug}/sample_input.json")

            readme_text = readme_path.read_text(encoding="utf-8")
            readme_lower = readme_text.lower()
            self.assertIn(pricing_domain, readme_lower, f"{slug}/README.md missing official pricing URL")
            self.assertIn(notice_prefix, readme_text, f"{slug}/README.md missing independence notice")
            self.assertTrue(
                any(kw in readme_lower for kw in upl_keywords),
                f"{slug}/README.md missing UPL disclaimer",
            )

            entry = killers.REGISTRY[slug]
            self.assertIn(pricing_domain, entry["incumbent_pricing_url"].lower(), slug)
            sample_payload = json.loads(sample_path.read_text(encoding="utf-8"))
            result = killers.run_killer(slug, sample_payload)
            self.assertTrue(result.get("upl_disclaimer"), f"{slug} output missing upl_disclaimer")
            self.assertTrue(
                str(result.get("independent_alternative_notice", "")).startswith(notice_prefix),
                f"{slug} output missing independent_alternative_notice",
            )

    def test_license_royalty_workflow_and_install_sh(self) -> None:
        license_path = REPO_ROOT / "LICENSE"
        self.assertTrue(license_path.is_file(), "Missing LICENSE")
        license_text = license_path.read_text(encoding="utf-8")
        self.assertIn("Apache License", license_text)
        self.assertIn("Version 2.0", license_text)

        royalty_path = REPO_ROOT / "ROYALTY_PROTOCOL.md"
        self.assertTrue(royalty_path.is_file(), "Missing ROYALTY_PROTOCOL.md")
        royalty_text = royalty_path.read_text(encoding="utf-8")
        self.assertIn("20%", royalty_text)
        self.assertTrue(
            "$0" in royalty_text or "zero custody" in royalty_text.lower() or "platform_fund_custody_usd" in royalty_text,
            "ROYALTY_PROTOCOL.md must state $0 platform custody",
        )

        workflow_path = REPO_ROOT / ".github" / "workflows" / "lh100_pr_gate.yml"
        self.assertTrue(workflow_path.is_file(), "Missing .github/workflows/lh100_pr_gate.yml")
        workflow_text = workflow_path.read_text(encoding="utf-8")
        self.assertIn("lh100", workflow_text)
        self.assertIn("check --strict", workflow_text)
        self.assertIn("unittest", workflow_text)
        self.assertIn("install.sh", workflow_text)
        non_comment_lines = [
            line for line in workflow_text.splitlines() if not line.lstrip().startswith("#")
        ]
        self.assertNotIn("pip install", "\n".join(non_comment_lines).lower())

        install_path = REPO_ROOT / "install.sh"
        self.assertTrue(install_path.is_file(), "Missing install.sh")
        sh_check = subprocess.run(
            ["sh", "-n", str(install_path)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(sh_check.returncode, 0, f"sh -n install.sh failed:\n{sh_check.stderr}")

    def test_pyproject_server_glama_examples_and_benchmarks(self) -> None:
        pyproject_path = REPO_ROOT / "pyproject.toml"
        self.assertTrue(pyproject_path.is_file(), "Missing pyproject.toml")
        pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertEqual(project["name"], "quark-protocol")
        self.assertEqual(project["version"], "1.0.0")
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project["requires-python"], ">=3.12")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["scripts"]["quark"], "quark_cli.cli:main")
        pkg_data = pyproject["tool"]["setuptools"]["package-data"]["*"]
        self.assertIn("spec/**/*.json", pkg_data)
        self.assertIn("killers/**/sample_input.json", pkg_data)

        server_path = REPO_ROOT / "server.json"
        self.assertTrue(server_path.is_file(), "Missing server.json")
        server_meta = json.loads(server_path.read_text(encoding="utf-8"))
        self.assertTrue(server_meta["$schema"].startswith("https://static.modelcontextprotocol.io/"))
        self.assertEqual(server_meta["version"], "1.0.0")
        self.assertEqual(server_meta["packages"][0]["identifier"], "quark-protocol")
        self.assertEqual(server_meta["remotes"][0]["url"], "https://raf.fastmesh.dev/mcp")
        self.assertIn("Not legal/tax/broker advice", server_meta["description"])
        self.assertIn("independent", server_meta["description"].lower())

        glama_path = REPO_ROOT / "glama.json"
        self.assertTrue(glama_path.is_file(), "Missing glama.json")
        glama_meta = json.loads(glama_path.read_text(encoding="utf-8"))
        self.assertEqual(glama_meta["$schema"], "https://glama.ai/mcp/schemas/server.json")
        self.assertIn("pjrpjr", glama_meta["maintainers"])

        benchmark_path = REPO_ROOT / "benchmarks" / "BENCHMARK_REPORT.md"
        self.assertTrue(benchmark_path.is_file(), "Missing benchmarks/BENCHMARK_REPORT.md")
        bench_text = benchmark_path.read_text(encoding="utf-8")
        self.assertIn("Not legal/tax/broker advice", bench_text)
        self.assertIn("Independent alternative; not affiliated with or endorsed by", bench_text)

        verify_script = REPO_ROOT / "examples" / "verify_all_5_killers.py"
        self.assertTrue(verify_script.is_file(), "Missing examples/verify_all_5_killers.py")


if __name__ == "__main__":
    unittest.main()
