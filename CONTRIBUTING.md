# Contributing to Quark-Protocol (`QXP/1.0`)

Thank you for contributing to `quark-protocol` (Apache-2.0). Every pull request—especially new or updated Task/Domain Adapters (`spec/tda/TDA-*.json`) and offline SaaS killers (`killers/`)—must pass our automated **`LH-100` Constitutional & Anti-Second-Gen-Glue CI Gate**.

---

## 1. Core Rules for Pure-Static `TDA` Pull Requests

1. **Exact 18 Top-Level Keys (`spec/tda_schema.json`)**:
   - Every `TDA` JSON file must contain **only** these 18 top-level keys:
     `schema_version`, `tda_id`, `name`, `generation`, `v2_op`, `mq_anchors`, `reference_build_cost_usd`, `maturity_tier`, `pillar_dependencies`, `static_parameters`, `official_portals`, `statutory_wait_clocks_days`, `hard_interlocks`, `non_insurable_disclosures`, `royalty_split`, `upl_disclaimer`, `independent_alternative_notice`, `provenance`.
2. **Zero Executable Code or Second-Generation Glue**:
   - Never add executable code, scripts, state machines, or conditional routing branches inside `TDA` JSON files.
   - Forbidden keys anywhere in the JSON tree: `code`, `script`, `python`, `exec`, `eval`, `state_machine`, `transitions`, `branch_logic`, `private_settlement`, `bypass_pillar`, `override_mq`, `workflow_steps`, `shell`, `sql`, `lambda`, `handler`.
3. **Immutable Axioms & Three Non-Waivable Pillars**:
   - Never alter or downgrade [`spec/mq16.json`](spec/mq16.json) (`MQ-01..16`).
   - `pillar_dependencies.waivable` must always be `false` with `v2_op_05_zero_custody`, `v2_op_09_readonly_hardware`, and `v2_op_14_escrow_lockbox` all `true`.
4. **2026 Active Portals Only (`spec/retired_2026_blacklist.json`)**:
   - **Never reference retired portals or banned active practices**: `IRS FIRE` (use `IRS IRIS`), `Lemon Squeezy` (use `Stripe Managed Payments` or `Paddle`), `Mercury Treasury` in Wave 0/1 (use `Fidelity Business Brokerage` `$1,000` min or `TreasuryDirect` `$100` min), active `Section 321` de minimis reliance (use post-de-minimis `CBP ACE` & EU `EUR 3` per HS line), legacy `19 CFR 177.9` (use `CBP eRulings` / `EU EBTI`), or `Form 5106` broker/PO-Box substitution.
   - **Zero forbidden patterns**: no residential `RUO` shipping, no office lithium storage/grinding, no unprepaid `LFP` disposal, no `1099` misclassification of fixed-shift teleop/apprentices, no `3GPP NTN` SMS/OTP resale, no chemical tracers in food/drugs/pet food, no `IRC § 170` deduction for commercial fees, and `$0` platform custody of third-party funds.
5. **Pure Python 3.12+ Standard Library Only**:
   - All Python code in `killers/`, `quark_cli/`, and `tests/` must use Python 3.12+ standard library modules only (`0` third-party dependencies) and pass under `python3 -I -B -W error`.
6. **Strict Repository Hygiene**:
   - **Zero** hardcoded local home directory paths, **zero** API keys/secrets/tokens/cookies, **zero** personal credentials, and **zero** unmasked payment card `PAN`/`CVV` or raw PII values.
   - Preserve explicit **UPL disclaimers** and `"Independent alternative; not affiliated with or endorsed by ..."` trademark notices.

---

## 2. Local Verification Checklist Before Opening a PR

Run these exact commands from the repository root (`python3 >= 3.12`):

```sh
python3 -E -s -B -W error -m quark_cli lh100 spec/tda/
python3 -E -s -B -W error -m quark_cli check --strict
python3 -I -B -W error -m unittest discover -s tests -t . -v
sh -n install.sh
```

---

## 3. `M-RCP-07` Maintainer Royalty Enrollment

Merged `TDA` contributions whose authors commit to ongoing `LH-100` parameter maintenance are eligible for **`20%` source-split royalties** (`$0` platform custody) under [`ROYALTY_PROTOCOL.md`](ROYALTY_PROTOCOL.md). Never place personal tax IDs (`W-9` / `W-8BEN-E`) or payout accounts inside git commits or PR descriptions.
