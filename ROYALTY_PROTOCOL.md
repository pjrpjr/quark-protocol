# Quark-Protocol Source-Split Maintainer Royalty Protocol (`M-RCP-07`)

> **Protocol Anchor**: `M-RCP-07` (`V2-OP-06`, `TDA-06C`) | **Pillar Lock**: `V2-OP-05` (`$0` Platform Custody)
> **Informational / Tax Notice**: This document describes commercial open-source maintainer split mechanics under `QXP/1.0`. It is **not** legal, securities, or tax advice. Contributors should consult qualified counsel and tax advisors regarding `W-8BEN-E` / `W-9` obligations in their jurisdiction.

---

## 1. Core Principle: `20%` Source-Split Royalty with `$0` Platform Custody

Under `QXP/1.0` (`M-RCP-07`), external contributors who author and actively maintain accepted **Task/Domain Adapters (`TDA-*.json`)** in `pjrpjr/quark-protocol` are eligible to receive **`20%` of net commercial protocol revenue** generated when live `QXP` gateways execute calls routed through their maintained `TDA`.

### 1.1 Active Maintenance Stewardship (Non-Security Structure)
To preserve compliance and avoid passive investment-contract characterization (`Howey` insulation), `M-RCP-07` royalties are **strictly earned commercial licensing/maintenance fees**, conditioned on active stewardship:
- Keeping statutory thresholds, official 2026 portal URLs, and wait clocks accurate as laws change (`TDA` PR updates),
- Passing every quarterly **`LH-100`** anti-second-generation-glue regression gate within the `14`-day remediation SLA,
- Resolving verified schema or regulatory-drift issues flagged on the maintained `TDA`.

### 1.2 `$0` Platform Fund Custody (`V2-OP-05` & `18 U.S.C. § 1960`)
Platform operating accounts hold **`$0`** of third-party royalty or counterparty funds at every instant:
- **Fiat Rail**: `Bank-as-Record` native `FBO` sub-ledgers or licensed Merchant of Record / split gateways (`Stripe Managed Payments`, `Stripe Connect`, `Paddle`), disbursing `20%` directly at payment capture time (`T+0` / `T+1 Clean Cut-Out`).
- **On-Chain / Machine Rail**: Non-custodial `Base USDC` + `HTTP x402` source-split waterfall contracts.
- **Exception Hardware Quorum (`TDA-06A`)**: Direct payouts `>$5,000`, escrow releases `>$50,000`, payee/bank modifications, or transactions exceeding `3x` the `90`-day median require physical `YubiKey 5C FIPS` dual-signing.
- **Idempotent Recovery Rule**: On gateway timeouts, systems must query external read-only bank/gateway settlement ledgers before reusing the original idempotency reference—never blind-retrying new transfers.

---

## 2. Tax Compliance: `IRS IRIS`, `W-8BEN-E`, and `45`-Day `TCC` Lead Time

Cross-border royalty and service disbursements obey strict 2026 tax reporting rules:
1. **Mandatory Portal (`IRS IRIS`)**:
   - All US `Form 1042-S` and `Form 1099` electronic filings use **`IRS IRIS`** (`https://www.irs.gov/iris`).
   - Legacy `IRS FIRE` was retired on **`2026-11-19`** and is permanently banned across all `QXP` implementations (`spec/retired_2026_blacklist.json`).
   - Gateway operators must apply for an **`IRS IRIS` Transmitter Control Code (`TCC`) at least `45` days prior** to first cross-border royalty issuance (automated **Day-14 red alert** if unfiled).
2. **`W-9` / `W-8BEN-E` & Automatic `30%` Statutory Withholding**:
   - US contributors submit a verified `IRS Form W-9` (`IRS TIN Matching`).
   - Non-US contributors/entities submit a valid `IRS Form W-8BEN` / `W-8BEN-E` before receiving payouts.
   - Any cross-border disbursement lacking a valid, unexpired `W-8BEN` / `W-8BEN-E` automatically applies **`30%` statutory backup/withholding** at the source-split layer.
3. **Transfer Pricing & Clawback Reserves**:
   - Common-control inter-entity settlements require independent spot **`FMV ± 5.0%`** pricing (`IRC § 482`) billed line-by-line via zero-free-text **`Peppol UBL`** e-invoices, passing `6 Del. C. § 18-607` solvency and `IRS AFR` floors (`TDA-06B`).
   - Where underlying tax credits or environmental contracts carry statutory audit windows, `V2-OP-15` locks **`18–60` month** clawback reserves.
4. **Public-Goods Separation (`IRC § 509(a)`)**:
   - Ecosystem public-goods trust allocations are strictly separated from commercial royalty streams: `0` founder board seats or votes, external donor-advised fund (`DAF`, e.g., `Fidelity Charitable`) incubation while active unrelated entities `N < 290` (`Form 1023` ~`191` days), `<= 8%` administrative cap, `21%–24%` `UBIT B`-account taxation on non-exempt fees, and zero `IRC § 170` charitable deductions for commercial quid-pro-quo fees.

---

## 3. Enrollment Checklist for `TDA` PR Authors

To attach `M-RCP-07` attribution to a new `TDA-*.json` PR:
1. Ensure the PR passes `quark lh100 spec/tda/` and `quark check --strict` with zero violations.
2. Confirm `royalty_split` fields match `spec/tda_schema.json` (`protocol: "M-RCP-07"`, `maintainer_share_pct: 20`, `platform_fund_custody_usd: 0`, `settlement_rail: "bank_as_record_fbo_mor_x402_source_split"`).
3. Never commit personal tax IDs, bank routing numbers, wallet private keys, or credentials to git—onboarding KYC/tax forms (`W-9` / `W-8BEN-E` / `OFAC`) occur strictly off-repo via the licensed settlement onboarding link after PR merge.
