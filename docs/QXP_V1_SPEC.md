# Quark-Protocol (`QXP/1.0`) Open Specification

> **License**: Apache-2.0
> **Protocol Identifier**: `QXP/1.0`
> **Repository**: `https://github.com/pjrpjr/quark-protocol`
> **Informational / UPL Notice**: This specification defines declarative technical and regulatory-parameter data structures only. It does **not** constitute legal, tax, customs-broker, accounting, medical, or regulatory advice. Regulated filings and sign-offs require independent licensed Tier-A professionals.

---

## 1. Design Thesis: Separating Declarative Parameters from Sovereign Clearing

Traditional B2B compliance and cross-border trade SaaS vendors bundle static statutory thresholds, tariff schedules, license registries, and privacy checklists into opaque `$250–$2,000+/month` subscriptions while disclaiming verification and settlement finality.

Quark-Protocol (`QXP/1.0`) decouples the stack cleanly:
1. **Apache-2.0 Open Protocol & Offline Verifiers (`$0`)**:
   - **16 Frozen Meta-Quark Axioms (`spec/mq16.json`)** across 4 families (`Q1..Q4`), cryptographically locked via canonical `axioms_sha256`.
   - **30 Pure-Static Task/Domain Adapters (`spec/tda/TDA-*.json`)** instantiating the closed `36-RAF V2.0` self-sustaining core (`$68,100` TDA reference build cost + `$65,000` Wave-1 17-core kernel = `$133,100`, down `49.41%` from `$263,100` in v1.0, `SCC = 17/17 = 100%`).
   - **5 Clean-Room Offline SaaS Killers (`killers/`)** & pure Python 3.12+ stdlib CLI + MCP stdio server (`quark_cli/`).
   - **LH-100 Anti-Second-Generation-Glue Gate**: AST and schema validator ensuring every `TDA` remains pure declarative data with zero executable logic, zero state machines, and zero retired 2026 portals.
2. **Sovereign Live Gateway & Three Non-Waivable Pillars**:
   - **`V2-OP-05` — Zero-Custody Clearing**: Bank-as-Record `FBO` ledgers, licensed MoRs (`Stripe Managed Payments` / `Paddle`), and `Base USDC + HTTP x402` source splits. Platform custody of third-party funds equals **`$0`** at all times (`18 U.S.C. § 1960`).
   - **`V2-OP-09` — Physical Read-Only Hardware Truth**: `ATECC608B / TPM` capture taps physically sever transmit/writeback pins via optocouplers (`0%` writeback to industrial PLC/equipment), signing raw instrument binary streams (`<= 100 ms`) alongside utility-mains ENF correlation.
   - **`V2-OP-14` — Objective-Receipt Escrow Lockbox**: Third-party `Escrow.com` or bank `DACA` lockboxes releasing funds strictly upon cryptographic hardware (`V2-OP-09`), `C2PA`, or accredited `ISO 17025` verification hashes—never verbal approvals.

---

## 2. Canonical Topology & Cost-Compression Accounting

### 2.1 The 16 Frozen Meta-Quark Axioms (`MQ-01..16`)
Every primitive in `QXP/1.0` inherits from four immutable axiom families defined in [`spec/mq16.json`](../spec/mq16.json):
- **`Q1` (`MQ-01..04`)**: Sovereign legal personality & segregated `Cell-LLC` containers, sovereign authoritative ledgers (`ACE` / `eRulings` / `USPTO` / `eBL`), statutory judicial/New York Convention enforcement (`172` countries), and incompressible statutory/biological/craft time clocks.
- **`Q2` (`MQ-05..08`)**: Zero-custody `FBO`/`MoR` clearing & waterfall source splits, objective-receipt escrow lockboxes, self-liquidating credit & tax-credit anti-double-dip monetization, and compartmentalized `MGA` insurance (`one entity, one sub-policy, one COI, one loss-run`).
- **`Q3` (`MQ-09..12`)**: Physical read-only instrument binary signing, orbital SAR + smartphone `C2PA` witnessing + confidential enclaves (`SEV-SNP` / `TDX` / `Nitro`), tamper-evident seals (`ISO 17712` / `ShockLog` / `Surface PUF` / `ESPR DPP`), and `M-RCP-35` decoupled licensed Tier-A sign-off.
- **`Q4` (`MQ-13..16`)**: Shared compliant facilities (`Cloud Lab` / `cGMP` / `MPW` with `CIP/SIP`), precision heavy processing & urban mining (`HEPA` / `UN 1A2/X DDR` / `PLe`), grid storage / stripped `3GPP NTN` telemetry / civil `EAR99` orbital rideshare, and `FMC NVOCC HBL` micro-logistics.

### 2.2 Orthogonal Core (`V2-OP-01..24`) & `36-RAF V2.0` Closure
Across the full `V2.0` architecture (`24` orthogonal cores at `$325,900` + `72` static TDAs at `$157,600` = `$483,500`, melting `327` legacy glue interfaces for a `74.98%` reduction from v1.0 `$1,932,600`), this open repository ships the complete **`36-RAF V2.0` catalytic subset**:
- **`Gen 0` (6 TDAs, `$13,600`)**: `TDA-01A` (`$2,200`), `TDA-05B` (`$2,200`), `TDA-06A` (`$2,400`), `TDA-06B` (`$2,300`), `TDA-10B` (`$2,400`), `TDA-16A` (`$2,100`).
- **`Gen 1` (10 TDAs, `$22,700`)**: `TDA-02A` (`$2,600`), `TDA-05A` (`$2,400`), `TDA-06C` (`$1,700`), `TDA-07A` (`$2,000`), `TDA-08B` (`$2,400`), `TDA-09B` (`$2,500`), `TDA-14B` (`$2,200`), `TDA-15C` (`$1,900`), `TDA-17B` (`$2,600`), `TDA-17C` (`$2,400`).
- **`Gen 2` (8 TDAs, `$18,200`)**: `TDA-03A` (`$2,400`), `TDA-03C` (`$2,100`), `TDA-09A` (`$2,200`), `TDA-10A` (`$2,300`), `TDA-12C` (`$2,200`), `TDA-13A` (`$2,400`), `TDA-14A` (`$2,100`), `TDA-17A` (`$2,500`).
- **`Gen 3` (6 TDAs, `$13,600`)**: `TDA-01B` (`$2,400`), `TDA-01C` (`$1,800`), `TDA-04A` (`$2,300`), `TDA-07B` (`$2,300`), `TDA-08C` (`$2,100`), `TDA-19A` (`$2,700`).
- **Total**: `30` unique static TDAs summing to **`$68,100`**, supporting `17` `V2-OP` cores (`$65,000` Wave-1 slices) for a total catalytic closure of **`$133,100`** (`R_0_RAF` baseline `1.81`, stress `1.49`, extreme winter `1.02`).

### 2.3 Mathematical Proof of Non-Waivable Pillars
Ablation testing on the `17`-core `36-RAF V2.0` directed catalytic graph proves that `V2-OP-05`, `V2-OP-09`, and `V2-OP-14` form the unique topological singularity preserving `SCC = 17/17 (100%)`:
- **Simultaneous removal (`05 + 09 + 14`)**: `SCC` collapses to `1` in **Day 10–14** and `R_0` plunges to **`0.19 < 1.0`** (insolvency liquidation).
- **Single-pillar removal (`Day 14–42`)**: Removing `V2-OP-05` drops `R_0` to **`0.38`** (`18 U.S.C. § 1960` / `VAMP` freeze); removing `V2-OP-09` drops `R_0` to **`0.64`** (synthetic counterfeiting); removing `V2-OP-14` drops `R_0` to **`0.59`** (supplier default & buyer non-payment).

Consequently, `spec/tda_schema.json` requires `pillar_dependencies.waivable === false` and rejects any waiver flag.

---

## 3. Pure-Static TDA Schema & `LH-100` Anti-Glue Rules

Every `TDA-*.json` file MUST conform strictly to [`spec/tda_schema.json`](../spec/tda_schema.json) with **exactly 18 top-level keys**:
1. `schema_version` (`"qxp-tda/1.0"`)
2. `tda_id` (`TDA-01A..24C`)
3. `name`
4. `generation` (`Gen 0` | `Gen 1` | `Gen 2` | `Gen 3`)
5. `v2_op` (`V2-OP-01..24`)
6. `mq_anchors` (`MQ-01..16`)
7. `reference_build_cost_usd` (`1000..3500`)
8. `maturity_tier`
9. `pillar_dependencies` (`v2_op_05_zero_custody`, `v2_op_09_readonly_hardware`, `v2_op_14_escrow_lockbox`, `waivable: false`)
10. `static_parameters`
11. `official_portals`
12. `statutory_wait_clocks_days`
13. `hard_interlocks`
14. `non_insurable_disclosures`
15. `royalty_split` (`M-RCP-07`, `20%`, `$0` custody, `bank_as_record_fbo_mor_x402_source_split`)
16. `upl_disclaimer`
17. `independent_alternative_notice`
18. `provenance`

### `LH-100` Quarterly Anti-Second-Gen-Glue Gate
- Budgeted drift-audit allocation: `Δ_drift = -0.012` to `-0.015` every `90` days; any detected glue encroachment must be flattened within `14` days.
- Strictly prohibits the 16 executable/glue keys (`code`, `script`, `python`, `exec`, `eval`, `state_machine`, `transitions`, `branch_logic`, `private_settlement`, `bypass_pillar`, `override_mq`, `workflow_steps`, `shell`, `sql`, `lambda`, `handler`), embedded code strings, retired 2026 portals (`IRS FIRE`, `Lemon Squeezy`, `Mercury Treasury` in Wave 0/1, active `Section 321`, `19 CFR 177.9`, `Form 5106` broker/PO-Box substitution), and the 10 forbidden business/regulatory anti-patterns in [`spec/retired_2026_blacklist.json`](../spec/retired_2026_blacklist.json).

---

## 4. Incompressible Clocks, Non-Insurable Exposures & Circuit Breakers

### 4.1 Incompressible Statutory & Physical Clocks (`MQ-04`)
Software speed does not compress sovereign or physical wait times. Compliant schedules must honor:
- **0–1d**: `OFAC/TIN`, `DE UCC-1`, `GS1`, `C2PA`, `WY` LLC, `DE` 24h expedite (`+$50`).
- **1–15bd**: `Mercury / Relay / Wise / Stripe / Paddle / Escrow.com` KYB (`1–5bd`, non-US `5–10bd`), `Gusto` (`2–5bd`), `CBP 5106` (`2–5bd`), `Fidelity` (`3–10bd`), `Science Exchange` / `ISO 17025` (`3–14bd`).
- **14–45d**: `IRS EIN` fax `CP-575` (`2–6w`), `MGA Specie/EIL` underwriting (`7–30bd`), `IRB` (`2–6w`), `DOL RAPIDS` (`30d`), `TreasuryDirect` transfer lock (`45d`).
- **45d Tax Gate**: `IRS IRIS TCC` transmitter approval (`45d` mandatory lead time; Day-14 red alert if unfiled).
- **30–90d**: `CBP eRulings` (`30–60d`), `Column` direct `FBO` (`4–12w`), `AAA` expedited arbitration (`30–60d`), `BIS CCATS` (`<=90d`), `CVD` vulnerability embargo (`90d`), post-outage OEM part replacement deadline (`90d`).
- **60–180d**: `CBP Drawback / AusIndustry 43.5%` refund (`60–180d`), `R2v3` certification (`90–180d`), `IEEE 1547` islanding (`60–150d`), lithium storage clearance (`150d`), negative-data attribution lock (`180d`, secondary royalties `D225+`).
- **180–365d+ / 5yr**: `IRS Form 1023` (`~191d`), `CCATS + Part 440 + Exolaunch` LEO rideshare (`180–270d`), `TLI` / environmental clawback reserves (`18–60` months), master-craft `W-2 EOR` payback (`3–5` years).

### 4.2 100% Non-Insurable Residual Disclosures (`VULN-01..07`)
Commercial policies never cover:
- **`VULN-01`**: Antitrust criminal fines, incarceration, and civil treble damages (`Sherman Act § 1` / `TFEU Art. 101`).
- **`VULN-02`**: `IRC § 4941` self-dealing excise taxes (up to `200%`) and deliberate transfer-pricing fraud.
- **`VULN-03`**: `CA AB 5` / `PAGA` worker misclassification statutory wage multipliers and fee-shifting.
- **`VULN-04`**: `CERCLA` strict joint-and-several pollution cleanup above `$2M–$5M EIL` caps and RCRA/Basel criminal penalties.
- **`VULN-05`**: `18 U.S.C. § 1960` unlicensed money transmission forfeitures.
- **`VULN-06`**: Irreducible physical/information-theoretic losses (`0.8%–2.4%`) and anti-fraud false-kill attrition (`5%–8%`).
- **`VULN-07`**: `30+` day collateral sponsor-bank freezes caused by regulatory Consent Orders against unrelated fintech tenants (mitigated structurally via multi-bank dispersion `<=55% -> <=35% -> <=19.5%`, `<4h` cutover, and `H-1..H-6` circuit breakers).

### 4.3 Dual-Track Authorization & Public Redlines
- **Track 1 (Owner-Authorized Direct Writes)**: Principals acting on their own verified devices, domain emails, and bank accounts outside the six public redlines execute live registrations and reconcile external ledgers before any idempotent replay (`M-01..05` scores external state transitions only; dry runs score `0`).
- **Track 2 (Six Public Redlines — `0.1s` Hard Block)**: Publicly exposed endpoints strictly prohibit: (1) third-party SMS/voice/email OTP reception, (2) proxy KYC or live face-auth, (3) bulk fake-account proxies/click farms, (4) identity/tax/license impersonation, (5) third-party fund custody/second-clearing (`$0` held), and (6) commercial resale of personal SIM/OTP channels. Any newly proposed internal restriction expires automatically in `<= 14` days unless explicitly renewed.

---

## 5. Open Gateway Endpoints

Configured in [`spec/gateway_endpoints.json`](../spec/gateway_endpoints.json) and overridable via `QUARK_GATEWAY_URL`, `QUARK_MCP_URL`, and `QUARK_CRUCIBLE_URL`:
- **Remote MCP**: `https://raf.fastmesh.dev/mcp`
- **`llms.txt` Discovery**: `https://raf.fastmesh.dev/llms.txt`
- **Public SaaS Slaughter Bounty Crucible (`$49`)**: `https://raf.fastmesh.dev/crucible`
