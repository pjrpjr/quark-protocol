# DutySlice

**Offline Post-2026 Landed Cost, US Tariff Stack, EU 27 VAT & Form 5106 Verifier**

- **Slug:** `dutyslice`
- **Incumbent Replaced:** Zonos (`https://zonos.com/pricing` — $2/order + 10% + $2k–$4k setup & Classify tiers)
- **License:** Apache-2.0 (`$0` local execution, zero third-party Python dependencies)

## What It Checks Offline

1. **US Post-2026 Suspended De Minimis:** Flags any shipment attempting duty-free de minimis clearance and enforces entry valuation from `$0.01`.
2. **US Tariff Stack Table:** Computes MFN + Section 301 + Reciprocal + IEEPA tariffs per line item (with built-in chapter/origin baselines and per-line rate overrides).
3. **CBP MPF & HMF:** Applies MPF at `0.3464%` (`$32.71` formal min / `$634.62` formal max, or `$2.62` informal reference) and HMF at `0.125%` on ocean shipments.
4. **CBP Form 5106 Physical-Address Check:** Rejects PO Boxes, virtual mailboxes, and customs broker / freight forwarder `c/o` address substitutions.
5. **EU 2026 Reform & All 27 EU VAT Rates:** Applies **EUR 3.00 per distinct HS-line** for low-value consignments `< EUR 150`, standard CCT ad-valorem duty `>= EUR 150`, and exact standard VAT rates across all 27 EU member states (`AT`..`SK`).

## Usage

```bash
quark kill dutyslice killers/dutyslice/sample_input.json --pretty
```

## Notices

> **UPL Disclaimer:** Informational compliance and trade pre-check output only. Not legal, tax, accounting, or customs brokerage advice. Consult licensed counsel or a licensed customs broker before filing official customs entries.

> Independent alternative; not affiliated with or endorsed by Zonos.
