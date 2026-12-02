# TariffGuard

**Offline HTS-10/HS-6 Validator, 2026 Tariff Alert Engine & Dual-Base Rules of Origin Checker**

- **Slug:** `tariffguard`
- **Incumbent Replaced:** Avalara Cross-Border (`https://www.avalara.com/us/en/products/international.html` — custom enterprise quote ~$50k–$75k+/yr market)
- **License:** Apache-2.0 (`$0` local execution, zero third-party Python dependencies)

## What It Checks Offline

1. **HTS-10 / HS-6 Validation:** Verifies digit count (`6`, `8`, or `10`), chapter bounds (`01`–`99`, excluding reserved `77`), and Chapter `98`/`99` pairing rules.
2. **2026 Reclassification & High-Scrutiny Alerts:** Flags Section 232 chapters (`72`, `73`, `76`, `87`), Section 301 chapters, and 2026 high-audit headings (`8507` batteries, `8541` solar, `8542` semiconductors, `8471` compute, `8703` EVs, `8806` drones, `3926`/`7326` misclassification traps).
3. **19 CFR 177.9 Trap & CBP eRulings Check:** Flags revoked/modified or legacy `19 CFR 177.9` citations and validates `NY`/`HQ` CBP eRulings format + CROSS verification reminder that MFN rulings do not bypass Chapter 99 tariffs.
4. **Dual-Base Rules of Origin:** Evaluates **CTH (4-digit)** and **CTSH (6-digit)** tariff shifts, **RVC Build-Down** `((AV - VNM) / AV)` and **RVC Build-Up** `(VOM / AV)` formulas, and **simple-assembly / repackaging transshipment risk**.

## Usage

```bash
quark kill tariffguard killers/tariffguard/sample_input.json --pretty
```

## Notices

> **UPL Disclaimer:** Informational customs classification and origin pre-check output only. Not legal or customs brokerage advice. Consult a licensed customs broker or trade counsel before claiming preferential origin or filing entries.

> Independent alternative; not affiliated with or endorsed by Avalara Cross-Border.
