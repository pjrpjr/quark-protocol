# Quark-Protocol (`QXP/1.0` / `v1.0.0`) Benchmark & Cost-Compression Report

> **UPL & Non-Advisory Disclaimer**: Not legal/tax/broker advice; independent alternative. All offline `killers/` utilities and `QXP/1.0` static parameters provide deterministic informational engineering pre-checks only. Regulated declarations, legal opinions, tax filings, and customs entries require independent licensed professionals.
>
> **Trademark & Independence Notice**: Independent alternative; not affiliated with or endorsed by Zonos, FOSSA, Castellum.AI, Avalara, or OneTrust.

---

## 1. Benchmark Methodology & Environment

- **Runtime**: Python `3.15.2` (minimum required: Python `3.12+` standard library only)
- **Third-Party Runtime Dependencies**: `0` (`dependencies = []` in [`pyproject.toml`](../pyproject.toml))
- **Network Calls During Offline Execution**: `0` (verified under isolated execution `python3 -E -s -B -W error`)
- **Reproducibility Command**:
  ```sh
  python3 -E -s -B -W error examples/verify_all_5_killers.py --iterations 10 --json
  python3 -E -s -B -W error -m quark_cli lh100 spec/tda/ --json
  ```

---

## 2. Measured Local Execution Latency & Receipt Determinism

All 5 offline compliance & trade SaaS killers were benchmarked on their shipped `killers/<slug>/sample_input.json` inputs across `10` iterations per tool (`--upgrade-live` receipt parity also verified):

| Offline Killer | Incumbent Replaced | First Run (ms) | Mean Latency (ms, n=10) | Min / Max (ms) | Findings | Deterministic `SHA-256` Receipt | Parity & Zero-PII Check |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| **`dutyslice`** | Zonos | `1.169` | `0.384` | `0.105` / `1.324` | `2` | `22f13ffaec83ce1a5e9e2241031d9f2ba1202b2e930a83a724191ca50310cd7f` | PASS (10/10 + `--upgrade-live`) |
| **`cleansbom`** | FOSSA | `0.339` | `0.204` | `0.072` / `0.876` | `2` | `0e2ee26315db9845bd456038c6de6a3ef7f14dc1923b68dccd41be4983c2bc1a` | PASS (10/10 + `--upgrade-live`) |
| **`clearscreen`** | Castellum.AI | `13.258` | `8.275` | `5.054` / `13.258` | `3` | `34680aa7e07fea51fb1d5ca4a3580196f1712467a24e6a822baba616f7426872` | PASS (10/10 + `--upgrade-live`) |
| **`tariffguard`** | Avalara Cross-Border | `0.440` | `0.118` | `0.065` / `0.440` | `2` | `7f2801b8160d963e0be1e04911c9a147ae9c74f0f0d1fbb9771cd24a4cb279f1` | PASS (10/10 + `--upgrade-live`) |
| **`privacysbom`** | OneTrust Data Mapping | `0.753` | `0.580` | `0.372` / `1.240` | `5` | `89a889006420781c8d580e6b2c317fb5fbc8a2ef46562ec032474cdb9c9b8c52` | PASS (0 raw PII echoed) |
| **Combined (`5` killers)** | — | — | **`9.561`** | — | `14` | — | **PASS (`5/5`)** |

Additional local gate timings observed on the same machine:
- **`privacysbom` synthetic PCI/HIPAA redline probe (`13` findings, zero raw PAN/CVV/SSN/email/IP/phone/DOB/ZIP3 echoed)**: `2.040 ms` (receipt `a91697be34c81d59263ec36de44368825970e6c8007ec2ce2991106ee3a0a62d`).
- **`quark lh100 spec/tda/` (`30` pure-static TDAs, `0` violations)**: `294 ms` (receipt `5ed4614afe28b4fb4f0425faec4296258a4222f9ead205cf363d5f42d422c1b8`).

---

## 3. Incumbent Public Pricing Comparison & `$49` Bounty Crucible Economics

| Incumbent SaaS | Public Reference URL | Public / Market 2026 Pricing | `$0` Apache-2.0 Offline CLI | `$49` Live Crucible / Sovereign Gateway |
| :--- | :--- | :--- | :--- | :--- |
| **Zonos** | `https://zonos.com/pricing` | `$2/order + 10% + $2,000–$4,000 setup` & Classify tiers | `quark kill dutyslice` (`$0`, offline) | Live `CBP ACE` / `eRulings` & `EU EBTI` routing (`$49` Crucible) |
| **FOSSA** | `https://fossa.com/pricing` | Free cap at `25 devs / 5 repos`; enterprise custom quote (`~$15k–$45k+/yr` market) | `quark kill cleansbom` (`$0`, offline) | Registry drift & `M-RCP-35` Tier-A blind review (`$49` Crucible) |
| **Castellum.AI** | `https://www.castellum.ai/` | Custom enterprise quote | `quark kill clearscreen` (`$0`, offline) | Live `OFAC/BIS/GLEIF vLEI` & `IRS TIN Match` (`$49` Crucible) |
| **Avalara Cross-Border** | `https://www.avalara.com/us/en/products/international.html` | Custom quote (`~$50k–$75k+/yr` market) | `quark kill tariffguard` (`$0`, offline) | `15`-min gazette patching & broker `eRulings` (`$49` Crucible) |
| **OneTrust Data Mapping** | `https://www.onetrust.com/pricing/` | Custom quote (`~$19k–$32k+/yr` market) | `quark kill privacysbom` (`$0`, offline) | Enclave (`SEV-SNP/TDX`) & statistical certification (`$49` Crucible) |

**Factual Pricing Notes**:
- Zonos transaction/setup tiers and FOSSA free-tier caps reflect figures published on their public pricing pages (`zonos.com/pricing`, `fossa.com/pricing`).
- Annual enterprise ranges (`~$15k–$45k+/yr` for FOSSA, `~$50k–$75k+/yr` for Avalara Cross-Border, `~$19k–$32k+/yr` for OneTrust Data Mapping) reflect public B2B enterprise market estimates; Castellum.AI and enterprise plans use custom quoting.
- Previewing cost compression against any incumbent SaaS locally (`quark crucible-preview <saas_name> --monthly-usd <N> --pretty`) computes deterministic ratios against the `$49` live SaaS Slaughter Bounty Crucible (for example, a `$500/mo` / `$6,000/yr` SaaS subscription represents `10.2x` monthly or `122.45x` annual spend relative to a one-time `$49` Crucible compilation, with `LOCAL_PREVIEW_ONLY` status and `$0.0` platform custody).

---

## 4. `QXP/1.0` Architecture & Outcome-Trust Summary

- **30 Pure-Static TDAs (`spec/tda/`)**: `$68,100` reference build cost across `Gen 0–3`, anchoring `17` Wave-1 orthogonal cores (`$65,000`, `SCC = 17/17 = 100%`).
- **Reality Proof Graph (`/proof-graph`, `quark proof-graph`)**: Verifies outcome-trust receipts (`V2-OP-09` read-only hardware binary SHA-256, `V2-OP-10` C2PA witnesses, `M-RCP-35` Tier-A golden traps, `V2-OP-14` escrow release) rather than uptime/ping latency alone.
- **Open Trust & Settlement Protocols (`/protocols`, `quark protocols`)**: `M-RCP-07` (`20%` maintainer source-split, `$0` custody), `M-RCP-35` (`5%` golden traps, `15%` blind overlap, `100%` right to decline), and `V2-OP-10` (`$5–$50` hardware C2PA witnessing with mandatory bystander face/plate blurring).
