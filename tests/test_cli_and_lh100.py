"""Tests for quark_cli, LH-100 constitutional PR gate, MCP stdio server, and install.sh.

Runnable in isolated mode with warnings as errors:
    python3 -I -B -W error tests/test_cli_and_lh100.py -v
    python3 -I -B -W error -m unittest discover -s tests -t . -v
"""

from __future__ import annotations

import copy
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from quark_cli.cli import EXPECTED_KILLER_SLUGS, main as cli_main
from quark_cli.config import load_gateway_endpoints
from quark_cli.lh100 import run_lh100, validate_tda_data
from quark_cli.mcp_server import serve_stdio

MAC_USER_PREFIX = "/" + "Users/"
LINUX_HOME_PREFIX = "/" + "home/"


def _run_cli_subprocess(args: list[str], *, env_overrides: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "-E", "-s", "-B", "-W", "error", "-m", "quark_cli", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _encode_content_length(payload: dict[str, object]) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _parse_content_length_stream(raw: bytes) -> list[dict[str, object]]:
    messages: list[dict[str, object]] = []
    idx = 0
    while idx < len(raw):
        sep = raw.find(b"\r\n\r\n", idx)
        if sep == -1:
            raise AssertionError(f"Missing header terminator in framed response at offset {idx}: {raw[idx:]!r}")
        header_block = raw[idx:sep].decode("ascii")
        length = None
        for line in header_block.split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
        if length is None:
            raise AssertionError(f"Missing Content-Length header in: {header_block!r}")
        body_start = sep + 4
        body_end = body_start + length
        messages.append(json.loads(raw[body_start:body_end].decode("utf-8")))
        idx = body_end
    return messages


class _GatewayTestHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/v1/proof-graph":
            payload: dict[str, object] = {
                "ok": True,
                "path": self.path,
                "events_count": 3,
                "verified_events_count": 3,
            }
        elif self.path == "/v1/protocols/royalty/leaderboard":
            payload = {
                "ok": True,
                "path": self.path,
                "royalty_pct": 20,
                "platform_custody_usd": 0.0,
                "leaderboard": [],
            }
        elif self.path == "/v1/protocols/tier-a/tickets":
            payload = {
                "ok": True,
                "path": self.path,
                "golden_trap_rate_pct": 5,
                "tickets": [],
            }
        else:
            payload = {"ok": True, "path": self.path}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        del format, args


class TestCliAndLh100(unittest.TestCase):
    """End-to-end verification for quark CLI, LH-100 gate, MCP server, and install.sh."""

    def test_doctor_and_check_strict(self) -> None:
        proc_doc = _run_cli_subprocess(["doctor", "--json"])
        self.assertEqual(proc_doc.returncode, 0, proc_doc.stderr or proc_doc.stdout)
        doc_data = json.loads(proc_doc.stdout)
        self.assertTrue(doc_data["passed"], doc_data)

        proc_chk = _run_cli_subprocess(["check", "--strict", "--json"])
        self.assertEqual(proc_chk.returncode, 0, f"check --strict failed:\n{proc_chk.stdout}\n{proc_chk.stderr}")
        chk_data = json.loads(proc_chk.stdout)
        self.assertTrue(chk_data["passed"], chk_data)
        self.assertTrue(chk_data["mq16"]["passed"])
        self.assertEqual(chk_data["tda_inventory"]["count"], 30)
        self.assertEqual(chk_data["tda_inventory"]["total_reference_build_cost_usd"], 68100)
        self.assertTrue(chk_data["lh100"]["passed"])
        self.assertTrue(chk_data["hygiene"]["passed"])

    def test_kill_all_5_and_upgrade_live(self) -> None:
        for slug in EXPECTED_KILLER_SLUGS:
            sample_path = REPO_ROOT / "killers" / slug / "sample_input.json"
            self.assertTrue(sample_path.is_file(), f"Missing {sample_path}")

            proc = _run_cli_subprocess(["kill", slug, str(sample_path), "--pretty"])
            self.assertEqual(proc.returncode, 0, f"quark kill {slug} failed:\n{proc.stderr}")
            data_plain = json.loads(proc.stdout)
            self.assertEqual(data_plain["slug"], slug)
            self.assertTrue(data_plain.get("sha256_receipt"))
            self.assertTrue(data_plain.get("upl_disclaimer"))
            self.assertIn("Independent alternative; not affiliated with or endorsed by", data_plain["independent_alternative_notice"])
            self.assertNotIn("upgrade_live", data_plain)

            proc_live = _run_cli_subprocess(["kill", slug, str(sample_path), "--upgrade-live"])
            self.assertEqual(proc_live.returncode, 0, proc_live.stderr)
            data_live = json.loads(proc_live.stdout)
            self.assertEqual(data_plain["sha256_receipt"], data_live["sha256_receipt"])
            self.assertIn("upgrade_live", data_live)
            self.assertTrue(data_live["upgrade_live"]["mcp_url"].endswith("/mcp"))
            self.assertTrue(data_live["upgrade_live"]["llms_txt_url"].endswith("/llms.txt"))
            self.assertEqual(data_live["upgrade_live"]["bounty_crucible_price_usd"], 49)

    def test_lh100_passes_all_30_real_tdas_deterministically_under_5s(self) -> None:
        tda_dir = REPO_ROOT / "spec" / "tda"
        r1 = run_lh100(tda_dir, repo_root=REPO_ROOT)
        r2 = run_lh100(tda_dir, repo_root=REPO_ROOT)

        self.assertTrue(r1["passed"], r1["violations"])
        self.assertEqual(r1["checked_files"], 30)
        self.assertEqual(r1["violations"], [])
        self.assertLess(r1["elapsed_ms"], 5000)
        self.assertEqual(r1["sha256_receipt"], r2["sha256_receipt"])

        # TDA-02A explicitly uses post-de-minimis / suspended language and must pass.
        tda_02a = json.loads((tda_dir / "TDA-02A.json").read_text(encoding="utf-8"))
        self.assertIn("post-de-minimis", json.dumps(tda_02a).lower())
        self.assertEqual(validate_tda_data(tda_02a, "TDA-02A.json", repo_root=REPO_ROOT), [])

        proc = _run_cli_subprocess(["lh100", "spec/tda/", "--json"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_out = json.loads(proc.stdout)
        self.assertEqual(cli_out["sha256_receipt"], r1["sha256_receipt"])

    def test_lh100_rejects_malicious_pr_fixtures(self) -> None:
        base_tda = json.loads((REPO_ROOT / "spec" / "tda" / "TDA-01A.json").read_text(encoding="utf-8"))

        fixtures: dict[str, dict[str, object]] = {}

        # 1. Top-level glue key & nested glue key
        f_glue_top = copy.deepcopy(base_tda)
        f_glue_top["state_machine"] = {"states": ["init", "settled"]}
        fixtures["glue_key_top"] = f_glue_top

        f_glue_nested = copy.deepcopy(base_tda)
        f_glue_nested["static_parameters"]["handler"] = "run_step"
        fixtures["glue_key_nested"] = f_glue_nested

        # 2. Embedded Python / JS code
        f_py_code = copy.deepcopy(base_tda)
        f_py_code["static_parameters"]["hook"] = "def " + "steal(): exec('import os')"
        fixtures["embedded_python_def_exec"] = f_py_code

        f_js_code = copy.deepcopy(base_tda)
        f_js_code["static_parameters"]["callback"] = "(x) => { return x; }"
        fixtures["embedded_js_arrow"] = f_js_code

        f_subproc = copy.deepcopy(base_tda)
        f_subproc["static_parameters"]["runner"] = "subprocess.run(['id'])"
        fixtures["embedded_subprocess"] = f_subproc

        f_import_lambda = copy.deepcopy(base_tda)
        f_import_lambda["static_parameters"]["expr"] = "import os; fn = lambda x: x"
        fixtures["embedded_import_lambda"] = f_import_lambda

        f_js_fn = copy.deepcopy(base_tda)
        f_js_fn["static_parameters"]["js_fn"] = "function(x) { return x; }"
        fixtures["embedded_js_function"] = f_js_fn

        # 3. Retired IRS FIRE & Mercury Treasury
        f_fire = copy.deepcopy(base_tda)
        f_fire["official_portals"][0]["name"] = "IRS FIRE"
        fixtures["retired_irs_fire"] = f_fire

        f_mercury = copy.deepcopy(base_tda)
        f_mercury["official_portals"][0]["name"] = "Mercury Treasury"
        fixtures["retired_mercury_treasury"] = f_mercury

        # 4. Retired Lemon Squeezy
        f_lemon = copy.deepcopy(base_tda)
        f_lemon["official_portals"][0]["name"] = "Lemon Squeezy Merchant"
        fixtures["retired_lemon_squeezy"] = f_lemon

        # 5. Missing UPL disclaimer & missing independent notice
        f_no_upl = copy.deepcopy(base_tda)
        f_no_upl["upl_disclaimer"] = ""
        fixtures["missing_upl_disclaimer"] = f_no_upl

        f_no_indep = copy.deepcopy(base_tda)
        f_no_indep["independent_alternative_notice"] = ""
        fixtures["missing_independent_notice"] = f_no_indep

        # 6. Non-zero custody & invalid royalty split
        f_custody = copy.deepcopy(base_tda)
        f_custody["royalty_split"]["platform_fund_custody_usd"] = 100
        fixtures["nonzero_platform_custody"] = f_custody

        f_share = copy.deepcopy(base_tda)
        f_share["royalty_split"]["maintainer_share_pct"] = 30
        fixtures["invalid_royalty_share"] = f_share

        # 7. Leaked secret token (constructed via concatenation)
        f_secret = copy.deepcopy(base_tda)
        f_secret["static_parameters"]["api_key"] = "gh" + "p_FakeSecretToken1234567890"
        fixtures["leaked_secret_token"] = f_secret

        # 8. Leaked local user home path (constructed via concatenation)
        f_path = copy.deepcopy(base_tda)
        f_path["static_parameters"]["export_dir"] = MAC_USER_PREFIX + "dev/private_keys"
        fixtures["leaked_user_path"] = f_path

        # 9. Waived V2-OP-05 pillar
        f_waived = copy.deepcopy(base_tda)
        f_waived["pillar_dependencies"]["waivable"] = True
        f_waived["pillar_dependencies"]["v2_op_05_zero_custody"] = False
        fixtures["waived_v2_op_05"] = f_waived

        # 10. Active Section 321 reliance & 19 CFR 177.9
        f_sec321 = copy.deepcopy(base_tda)
        f_sec321["static_parameters"]["customs_regime"] = "Active reliance on Section 321 duty-free"
        fixtures["active_section_321"] = f_sec321

        f_177_9 = copy.deepcopy(base_tda)
        f_177_9["static_parameters"]["ruling_citation"] = "19 CFR 177.9"
        fixtures["retired_19_cfr_177_9"] = f_177_9

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for name, payload in fixtures.items():
                target = tmp / f"{name}.json"
                target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                res = run_lh100(target, repo_root=REPO_ROOT)
                self.assertFalse(res["passed"], f"LH-100 unexpectedly passed fixture '{name}'")
                self.assertGreater(len(res["violations"]), 0, name)

                proc = _run_cli_subprocess(["lh100", str(target), "--json"])
                self.assertEqual(proc.returncode, 1, f"CLI lh100 should exit 1 for '{name}'")

    def test_route_offline_and_probe_with_env_overrides(self) -> None:
        proc_offline = _run_cli_subprocess(["route"])
        self.assertEqual(proc_offline.returncode, 0, proc_offline.stderr)
        route_data = json.loads(proc_offline.stdout)
        self.assertEqual(route_data["protocol"], "QXP/1.0")
        self.assertTrue(route_data["gateway_base_url"].startswith("https://"))
        self.assertTrue(route_data["handoff_synced"])
        self.assertTrue(route_data["proof_graph_url"].endswith("/proof-graph"))
        self.assertTrue(route_data["proof_graph_api_url"].endswith("/v1/proof-graph"))
        self.assertTrue(route_data["protocols_url"].endswith("/protocols"))
        self.assertTrue(route_data["crucible_bounties_url"].endswith("/v1/crucible/bounties"))
        self.assertEqual(len(route_data.get("v2_op_routes", {})), 17)
        self.assertNotIn("probes", route_data)

        old_env = {k: os.environ.get(k) for k in ("QUARK_GATEWAY_URL", "QUARK_MCP_URL", "QUARK_CRUCIBLE_URL")}
        try:
            os.environ["QUARK_GATEWAY_URL"] = "https://custom-gw.example.test/"
            os.environ["QUARK_MCP_URL"] = "https://custom-mcp.example.test/rpc"
            os.environ["QUARK_CRUCIBLE_URL"] = "https://custom-crucible.example.test/run"
            overridden = load_gateway_endpoints(REPO_ROOT)
            self.assertEqual(overridden["gateway_base_url"], "https://custom-gw.example.test")
            self.assertEqual(overridden["mcp_url"], "https://custom-mcp.example.test/rpc")
            self.assertEqual(overridden["crucible_url"], "https://custom-crucible.example.test/run")
            self.assertEqual(overridden["llms_txt_url"], "https://custom-gw.example.test/llms.txt")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _GatewayTestHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            proc_probe = _run_cli_subprocess(
                ["route", "--probe", "--endpoint", "all", "--timeout", "4"],
                env_overrides={"QUARK_GATEWAY_URL": f"http://127.0.0.1:{port}"},
            )
            self.assertEqual(proc_probe.returncode, 0, proc_probe.stderr or proc_probe.stdout)
            probe_data = json.loads(proc_probe.stdout)
            self.assertEqual(probe_data["probes"]["mcp"]["status_code"], 200)
            self.assertEqual(probe_data["probes"]["llms"]["status_code"], 200)
            self.assertEqual(probe_data["probes"]["crucible"]["status_code"], 200)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_mcp_stdio_content_length_and_ndjson(self) -> None:
        samples = {
            slug: json.loads((REPO_ROOT / "killers" / slug / "sample_input.json").read_text(encoding="utf-8"))
            for slug in EXPECTED_KILLER_SLUGS
        }
        bad_tda = json.loads((REPO_ROOT / "spec" / "tda" / "TDA-01A.json").read_text(encoding="utf-8"))
        bad_tda["royalty_split"]["platform_fund_custody_usd"] = 99

        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "quark_dutyslice", "arguments": samples["dutyslice"]}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "quark_cleansbom", "arguments": samples["cleansbom"]}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "quark_clearscreen", "arguments": samples["clearscreen"]}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "quark_tariffguard", "arguments": samples["tariffguard"]}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "quark_privacysbom", "arguments": samples["privacysbom"]}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "quark_tda_lookup", "arguments": {"tda_id": "TDA-01A"}}},
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "quark_lh100_validate", "arguments": {"path": "spec/tda/TDA-02A.json"}}},
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "quark_lh100_validate", "arguments": {"tda": bad_tda}}},
        ]

        # 1) Content-Length framed mode via in-memory binary streams
        framed_in = io.BytesIO(b"".join(_encode_content_length(r) for r in requests))
        framed_out = io.BytesIO()
        self.assertEqual(serve_stdio(framed_in, framed_out, repo_root=REPO_ROOT), 0)
        framed_responses = _parse_content_length_stream(framed_out.getvalue())
        self.assertEqual([r["id"] for r in framed_responses], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])

        tools = framed_responses[1]["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        self.assertEqual(
            tool_names,
            {
                "quark_dutyslice",
                "quark_cleansbom",
                "quark_clearscreen",
                "quark_tariffguard",
                "quark_privacysbom",
                "quark_lh100_validate",
                "quark_tda_lookup",
            },
        )
        for idx, slug in enumerate(EXPECTED_KILLER_SLUGS, start=2):
            self.assertEqual(framed_responses[idx]["result"]["structuredContent"]["slug"], slug)
            self.assertFalse(framed_responses[idx]["result"]["isError"])
        self.assertEqual(framed_responses[7]["result"]["structuredContent"]["count"], 1)
        self.assertEqual(framed_responses[7]["result"]["structuredContent"]["tdas"][0]["tda_id"], "TDA-01A")
        self.assertTrue(framed_responses[8]["result"]["structuredContent"]["passed"])
        self.assertFalse(framed_responses[9]["result"]["structuredContent"]["passed"])

        # 2) Newline-delimited JSON-RPC stdio over live `quark mcp` subprocess
        ndjson_payload = "".join(json.dumps(r) + "\n" for r in requests)
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", "-W", "error", "-m", "quark_cli", "mcp"],
            cwd=REPO_ROOT,
            input=ndjson_payload,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        nd_lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual([r["id"] for r in nd_lines], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(nd_lines[2]["result"]["structuredContent"]["slug"], "dutyslice")
        self.assertTrue(nd_lines[8]["result"]["structuredContent"]["passed"])
        self.assertFalse(nd_lines[9]["result"]["structuredContent"]["passed"])

    def test_install_sh_syntax_and_offline_prefix_wrapper(self) -> None:
        install_sh = REPO_ROOT / "install.sh"
        self.assertTrue(install_sh.is_file())
        sh_check = subprocess.run(["sh", "-n", str(install_sh)], capture_output=True, text=True, check=False)
        self.assertEqual(sh_check.returncode, 0, sh_check.stderr)

        # Verify install.sh installs a working wrapper from an offline local git repo mirror.
        if not shutil.which("git"):
            self.skipTest("git binary not installed")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            source_mirror = tmp / "mirror"
            source_mirror.mkdir()
            for item in ("quark_cli", "killers", "spec"):
                shutil.copytree(REPO_ROOT / item, source_mirror / item)
            subprocess.run(["git", "init", "-b", "main"], cwd=source_mirror, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.invalid"], cwd=source_mirror, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=source_mirror, check=True)
            subprocess.run(["git", "add", "."], cwd=source_mirror, check=True)
            subprocess.run(["git", "commit", "-m", "test mirror"], cwd=source_mirror, capture_output=True, check=True)

            prefix_dir = tmp / "opt" / "quark"
            bin_dir = tmp / "bin"
            env = os.environ.copy()
            env["QUARK_REPO_URL"] = source_mirror.as_uri()
            env["QUARK_INSTALL_DIR"] = str(prefix_dir)
            env["QUARK_BIN_DIR"] = str(bin_dir)

            install_proc = subprocess.run(
                ["sh", str(install_sh), "--prefix", str(prefix_dir), "--bin-dir", str(bin_dir)],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(install_proc.returncode, 0, install_proc.stderr or install_proc.stdout)

            wrapper = bin_dir / "quark"
            self.assertTrue(wrapper.is_file())
            self.assertTrue(os.access(wrapper, os.X_OK))

            # Execute wrapper from a completely unrelated working directory (/tmp).
            run_wrapper = subprocess.run(
                [str(wrapper), "doctor", "--json"],
                cwd=tempfile.gettempdir(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_wrapper.returncode, 0, run_wrapper.stderr or run_wrapper.stdout)
            doctor_json = json.loads(run_wrapper.stdout)
            self.assertTrue(doctor_json["passed"])

    def test_cli_main_callable(self) -> None:
        buf = io.StringIO()
        old_stdout = sys.stdout
        try:
            sys.stdout = buf
            rc = cli_main(["route"])
        finally:
            sys.stdout = old_stdout
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["protocol"], "QXP/1.0")

    def test_proof_graph_protocols_and_crucible_preview_cli(self) -> None:
        # 1. Offline proof-graph & protocols
        pg_proc = _run_cli_subprocess(["proof-graph"])
        self.assertEqual(pg_proc.returncode, 0, pg_proc.stderr)
        pg_data = json.loads(pg_proc.stdout)
        self.assertEqual(pg_data["mode"], "offline_spec")
        self.assertEqual(pg_data["invariants"]["platform_custody_usd"], 0.0)
        self.assertIn("reality_proof_graph", pg_data["comparison_vs_latency_directories"])
        self.assertTrue(pg_data.get("upl_disclaimer"))

        proto_proc = _run_cli_subprocess(["protocols"])
        self.assertEqual(proto_proc.returncode, 0, proto_proc.stderr)
        proto_data = json.loads(proto_proc.stdout)
        self.assertEqual(proto_data["protocols"]["M-RCP-07"]["maintainer_share_pct"], 20)
        self.assertEqual(proto_data["protocols"]["M-RCP-35"]["golden_trap_rate_pct"], 5)
        self.assertEqual(proto_data["protocols"]["V2-OP-10"]["payout_range_usd"], [5, 50])

        # 2. Live proof-graph & protocols via proxy-stripped local mock server
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _GatewayTestHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            env_gw = {"QUARK_GATEWAY_URL": f"http://127.0.0.1:{port}"}

            pg_live = _run_cli_subprocess(["proof-graph", "--live", "--timeout", "4"], env_overrides=env_gw)
            self.assertEqual(pg_live.returncode, 0, pg_live.stderr or pg_live.stdout)
            pg_live_json = json.loads(pg_live.stdout)
            self.assertEqual(pg_live_json["mode"], "live")
            self.assertTrue(pg_live_json["live_fetch"]["ok"])
            self.assertEqual(pg_live_json["live_fetch"]["data"]["path"], "/v1/proof-graph")

            proto_live = _run_cli_subprocess(["protocols", "--live", "--timeout", "4"], env_overrides=env_gw)
            self.assertEqual(proto_live.returncode, 0, proto_live.stderr or proto_live.stdout)
            proto_live_json = json.loads(proto_live.stdout)
            self.assertTrue(proto_live_json["live_fetch"]["royalty_leaderboard"]["ok"])
            self.assertEqual(
                proto_live_json["live_fetch"]["royalty_leaderboard"]["data"]["path"],
                "/v1/protocols/royalty/leaderboard",
            )
            self.assertTrue(proto_live_json["live_fetch"]["tier_a_tickets"]["ok"])
            self.assertEqual(
                proto_live_json["live_fetch"]["tier_a_tickets"]["data"]["path"],
                "/v1/protocols/tier-a/tickets",
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        # 3. crucible-preview deterministic output, cost compression, and error handling
        cp_proc = _run_cli_subprocess(
            ["crucible-preview", "Zonos", "--monthly-usd", "500", "--category", "customs", "--pretty"]
        )
        self.assertEqual(cp_proc.returncode, 0, cp_proc.stderr)
        cp_data = json.loads(cp_proc.stdout)
        self.assertEqual(cp_data["saas_name"], "Zonos")
        self.assertEqual(cp_data["payment_status"], "LOCAL_PREVIEW_ONLY")
        self.assertEqual(cp_data["platform_custody_usd"], 0.0)
        self.assertEqual(cp_data["crucible_economics"]["live_crucible_price_usd"], 49.0)
        self.assertEqual(cp_data["crucible_economics"]["monthly_to_crucible_ratio_x"], 10.2)
        self.assertEqual(cp_data["crucible_economics"]["annual_to_crucible_ratio_x"], 122.45)
        self.assertEqual(len(cp_data["candidate_tdas"]), 3)
        self.assertIn("dutyslice", [k["slug"] for k in cp_data["matching_offline_killers"]])
        self.assertEqual(len(cp_data["sha256_receipt"]), 64)
        self.assertIn("Independent alternative; not affiliated with or endorsed by Zonos.", cp_data["independent_alternative_notice"])

        # Determinism check
        cp_proc_2 = _run_cli_subprocess(
            ["crucible-preview", "Zonos", "--monthly-usd", "500", "--category", "customs"]
        )
        self.assertEqual(cp_proc_2.returncode, 0)
        self.assertEqual(json.loads(cp_proc_2.stdout)["sha256_receipt"], cp_data["sha256_receipt"])

        # Invalid monthly spend rejected
        cp_bad = _run_cli_subprocess(["crucible-preview", "Zonos", "--monthly-usd", "0"])
        self.assertNotEqual(cp_bad.returncode, 0)

    def test_verify_all_5_killers_example_script(self) -> None:
        script = REPO_ROOT / "examples" / "verify_all_5_killers.py"
        self.assertTrue(script.is_file(), "Missing examples/verify_all_5_killers.py")
        proc = subprocess.run(
            [sys.executable, "-E", "-s", "-B", "-W", "error", str(script), "--iterations", "2", "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        report = json.loads(proc.stdout)
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["killers"]), 5)
        self.assertTrue(all(k["receipt_parity"] for k in report["killers"]))
        self.assertTrue(report["privacysbom_zero_pii_redline_probe"]["passed"])


if __name__ == "__main__":
    unittest.main()
