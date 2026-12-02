# Quark-Protocol (`QXP/1.0`) OSS Security, Hygiene & Release Audit Report

> **Audit Scope**: Public OSS repository `pjrpjr/quark-protocol` (`QXP/1.0`, Apache-2.0) — Pre-Push Veto Gate, Post-Push Verification & Step B Handoff Sync Audit
> **Public Repository**: `https://github.com/pjrpjr/quark-protocol` (`main` baseline `627020dbc4822fd70203ff565ee4f60889c3fea5` + Step B sync of `spec/gateway_endpoints.json` & `AUDIT_REPORT_OSS.md`)
> **Overall Verdict**: **PASS** (Pre-Push, Post-Push & Step B sync gates verified; zero secrets, zero local home paths, zero third-party Python dependencies, CI green)

---

## 1. Executive Summary

Independent red-team audit and release-gate verification completed across all `77` tracked public files of `pjrpjr/quark-protocol`, `spec/gateway_endpoints.json` handoff sync, and all `9` gitignored local market/receipt JSON artifacts (`publish_receipts.json` + `8` `market_submissions/*.json`):

1. **Pre-Push Veto Caught & Resolved (`1` Defect Fixed)**:
   - **Finding**: `README.md`, `CONTRIBUTING.md`, and `.github/PULL_REQUEST_TEMPLATE.md` initially instructed contributors to run `python3 -I -B -W error -m quark_cli ...` from a cloned repository checkout. On Python 3.12+ (`3.15.2` verified), `-I` implies `-P` (`safe_path`), omitting the current working directory from `sys.path` and failing with `No module named quark_cli`.
   - **Resolution**: Replaced all `15` copy-paste `-m quark_cli` invocations in those `3` files with `python3 -E -s -B -W error -m quark_cli ...` (matching `.github/workflows/lh100_pr_gate.yml`), while preserving `python3 -I -B -W error -m unittest discover -s tests -t . -v` and adding `tests/__init__.py`.
2. **Post-Push Public Verification Passed (`627020d`)**:
   - Unauthenticated proxy-stripped HTTP checks returned `HTTP/2 200` on both the repository page and raw `install.sh`.
   - Fresh shallow clone into an isolated temporary directory verified `77` tracked files, `0` leaked private market/credential files, `34/34` `unittest` passes under `python3 -I -B -W error`, `quark_cli check --strict` `PASS`, `quark_cli lh100 spec/tda/` `PASS`, and `sh -n install.sh` exit `0`, after which the temporary clone directory was deleted.
   - GitHub Actions workflow **`LH-100 Constitutional PR Gate`** (run `#46905118997`) completed with `conclusion: success` in `15s`.
3. **Gateway Handoff Sync (`spec/gateway_endpoints.json`)**:
   - Synced to `raf36-public-handoff/2.0` (`handoff_synced: true`, `handoff_source: "raf36-public-handoff/2.0"`, `well_known_mcp_url: "https://raf.fastmesh.dev/.well-known/mcp.json"`, `agent_card_url: "https://raf.fastmesh.dev/.well-known/agent-card.json"`).
   - Live proxy-bypassed HTTP GET probes returned `200` on `/mcp`, `/llms.txt`, `/crucible`, `/.well-known/mcp.json`, and `/.well-known/agent-card.json`.
4. **Local Market Submissions & Publish Receipts Audit (`9/9` Clean)**:
   - Audited `publish_receipts.json` and all `8` `market_submissions/*.json` files (`glama.json`, `mintmcp.json`, `arcade.json`, `smithery.json`, `treg.json`, `monid.json`, `composio.json`, `rapidapi.json`): all `9/9` parse as valid JSON, contain `0` secrets, cookies, tokens, local home paths, or personal emails, and remain excluded from git via `.gitignore`.

---

## 2. Pre-Push & Step B Gate Verification Matrix

| Check | Command / Target | Observed Result |
| :--- | :--- | :--- |
| Full test suite (isolated mode) | `python3 -I -B -W error -m unittest discover -s tests -t . -v` | **PASS** (`34/34` tests OK) |
| OSS hygiene suite (direct) | `python3 -I -B -W error tests/test_oss_hygiene.py -v` | **PASS** (`7/7` tests OK) |
| Strict governance & spec gate | `python3 -E -s -B -W error -m quark_cli check --strict` | **PASS** (`mq16`, `30/30` TDAs = `$68,100`, LH-100, hygiene, strict OSS) |
| LH-100 static TDA gate | `python3 -E -s -B -W error -m quark_cli lh100 spec/tda/` | **PASS** (`checked=30`, `violations=0`, receipt `5ed4614afe28b4fb4f0425faec4296258a4222f9ead205cf363d5f42d422c1b8`) |
| Environment & registry doctor | `python3 -E -s -B -W error -m quark_cli doctor` | **PASS** (Python `3.15.2`, stdlib-only, specs, `30/30` TDAs, `5` killers) |
| Installer POSIX syntax | `sh -n install.sh` | **PASS** (exit `0`) |
| Secret / token / key / cookie scan | `tests/test_oss_hygiene.py` across all tracked files | **PASS** (`0` hits) |
| Local user home path scan | `tests/test_oss_hygiene.py` across all tracked files | **PASS** (`0` hits) |
| Pure Python stdlib AST check | `ast.parse` across `killers/`, `quark_cli/`, `tests/` | **PASS** (`0` third-party imports) |
| Local `publish_receipts.json` + `market_submissions/` | `9` gitignored JSON files scanned for secrets/cookies/tokens/paths/emails | **PASS** (`9/9` valid JSON, `0` hits) |

---

## 3. Specification, Killer & Constitutional Compliance Audit

- **`spec/mq16.json`**: `16` frozen axioms (`MQ-01..16`, `Q1..Q4`), verified canonical `axioms_sha256` (`78925a71adfeee5219fb1795cb6564b3ca714c6526cea1a6fec372e2d356aa1e`).
- **`spec/tda/` (`30` Static TDAs)**:
  - `Gen 0` (`6` packs): `$13,600` (`TDA-01A`, `TDA-05B`, `TDA-06A`, `TDA-06B`, `TDA-10B`, `TDA-16A`)
  - `Gen 1` (`10` packs): `$22,700` (`TDA-02A`, `TDA-05A`, `TDA-06C`, `TDA-07A`, `TDA-08B`, `TDA-09B`, `TDA-14B`, `TDA-15C`, `TDA-17B`, `TDA-17C`)
  - `Gen 2` (`8` packs): `$18,200` (`TDA-03A`, `TDA-03C`, `TDA-09A`, `TDA-10A`, `TDA-12C`, `TDA-13A`, `TDA-14A`, `TDA-17A`)
  - `Gen 3` (`6` packs): `$13,600` (`TDA-01B`, `TDA-01C`, `TDA-04A`, `TDA-07B`, `TDA-08C`, `TDA-19A`)
  - **Total `reference_build_cost_usd`**: **`$68,100`** (`30/30` unique IDs; strict `18`-key schema; `pillar_dependencies.waivable == false`; `royalty_split.maintainer_share_pct == 20`; `royalty_split.platform_fund_custody_usd == 0`).
  - **LH-100 Malicious Fixture Rejection**: Verified rejection of glue keys (`state_machine`, `handler`), embedded Python/JS/shell snippets, retired 2026 portals (`IRS FIRE`, `Lemon Squeezy`, `Mercury Treasury`, active `Section 321`, `19 CFR 177.9`), waived pillars, non-zero custody, missing UPL/independence notices, leaked secret tokens, and local home paths.
- **5 Clean-Room SaaS Killers (`killers/`)**:
  - `dutyslice` (Zonos `zonos.com/pricing`), `cleansbom` (FOSSA `fossa.com/pricing`), `clearscreen` (Castellum.AI `castellum.ai`), `tariffguard` (Avalara `avalara.com`), `privacysbom` (OneTrust `onetrust.com/pricing`).
  - All `5` verified for `README.md`, official pricing URL, UPL disclaimer, `"Independent alternative; not affiliated with or endorsed by ..."` notice, deterministic `sha256_receipt` (`--upgrade-live` receipt-invariant), and zero raw PAN/CVV/SSN/PII echoing in `privacysbom`.
- **Governance & Licensing**:
  - `LICENSE`: Official Apache License, Version 2.0 (`201` lines).
  - `ROYALTY_PROTOCOL.md`: `M-RCP-07` `20%` maintainer source-split with `$0` platform custody and `IRS IRIS` (`45`-day TCC / `W-8BEN-E`) rules.

---

## 4. Post-Push Public Verification, Gateway Sync & CI Results

1. **Public GitHub HTTP Verification (proxy environment variables stripped)**:
   - `HEAD https://github.com/pjrpjr/quark-protocol` -> `HTTP/2 200`
   - `HEAD https://raw.githubusercontent.com/pjrpjr/quark-protocol/main/install.sh` -> `HTTP/2 200`
2. **Fresh Public Clone Verification (`627020d`)**:
   - Cloned `https://github.com/pjrpjr/quark-protocol.git` into an isolated temporary clone directory (`/tmp/verify-quark-clone-98770`), verified `77` tracked files and `0` private artifacts (`market_submissions/`, `publish_receipts.json`, `.env*`, `vault.*`, `bootstrap_keys.json` all absent).
   - Ran `python3 -I -B -W error -m unittest discover -s tests -t . -v` (`34/34` OK), `quark_cli check --strict` (`PASS`), `quark_cli lh100 spec/tda/` (`30` files, `0` violations, `50ms`, receipt `5ed4614afe28b4fb4f0425faec4296258a4222f9ead205cf363d5f42d422c1b8`), and `sh -n install.sh` (`OK`), then deleted the temporary clone directory (`deleted`).
3. **GitHub Actions CI Status**:
   - Workflow: `LH-100 Constitutional PR Gate` (`.github/workflows/lh100_pr_gate.yml`)
   - Run ID: `46905118997` (`https://github.com/pjrpjr/quark-protocol/actions/runs/46905118997`) on `627020dbc4822fd70203ff565ee4f60889c3fea5` -> `completed` / **`success`** (`15s`).
4. **Synced Gateway Route Verification (`spec/gateway_endpoints.json`)**:
   - `handoff_synced: true`, `handoff_source: "raf36-public-handoff/2.0"`
   - `quark_cli route --probe --endpoint all` -> `HTTP 200` on `https://raf.fastmesh.dev/mcp`, `https://raf.fastmesh.dev/llms.txt`, and `https://raf.fastmesh.dev/crucible`.
   - Proxy-stripped `curl` GET -> `HTTP 200` on `https://raf.fastmesh.dev/.well-known/mcp.json` and `https://raf.fastmesh.dev/.well-known/agent-card.json`.

---

## 5. Isolation Verification (7 Protected Zones)

All `7` forbidden local directories/repositories remained free of any writes by this audit or OSS build swarm:
- `reality-os-network`: `git status --short` unchanged (`?? docs/` pre-existing only).
- `raf36-meta-factory`: strictly read-only inspection (`public_domain_handoff.json` generated externally at `2026-12-02T14:40:03Z`).
- `singularity`, `singularity_creds`, `universal-mcpifier`, `swallow-anything-repo`, `empire-anything`: directory metadata and timestamps unchanged relative to pre-audit baseline.
