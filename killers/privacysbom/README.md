# PrivacySBOM

**Offline PII/PHI Inventory, PCI-DSS Luhn PAN/CVV Redline, 18 HIPAA Safe Harbor Checks & Cross-Border Transfer Matrix**

- **Slug:** `privacysbom`
- **Incumbent Replaced:** OneTrust Data Mapping (`https://www.onetrust.com/pricing/` — ~$19k–$32k+/yr market)
- **License:** Apache-2.0 (`$0` local execution, zero third-party Python dependencies)

## What It Checks Offline

1. **PCI-DSS Redline:** Scans data inventories and sample records for Luhn-validated PANs (`13`–`19` digits) and prohibited CVV/CVC/CID/track-data storage.
2. **Full 18 HIPAA Safe Harbor Identifiers (45 CFR §164.514(b)(2)):** Checks all 18 identifier categories, flags all **17 restricted `<20,000`-population 3-digit ZIP prefixes** (`036`..`893`), untruncated 5/9-digit ZIPs, full dates, and **ages > 89**.
3. **Cross-Border Transfer Matrix (`EU`, `UK`, `CN`, `US`, `CA`, `APAC`):** Enforces GDPR Chapter V SCC + Transfer Impact Assessment (TIA), UK IDTA/Data Bridge, and China PIPL CAC mechanisms.
4. **Zero Raw PII Echo:** Strictly masks and redacts all detected PAN, CVV, SSN, email, IP, ZIP, and date values before returning output.

## Usage

```bash
quark kill privacysbom killers/privacysbom/sample_input.json --pretty
```

## Notices

> **UPL Disclaimer:** Informational privacy and data-mapping pre-check output only. Not legal advice. Consult qualified privacy counsel / DPO / QSA before making compliance determinations.

> Independent alternative; not affiliated with or endorsed by OneTrust Data Mapping.
