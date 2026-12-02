# ClearScreen

**Offline Sanctions Entity Fuzzy Matcher, IRS EIN/LEI Validator & FCRA §611 Adjudication Guard**

- **Slug:** `clearscreen`
- **Incumbent Replaced:** Castellum.AI (`https://www.castellum.ai/` — custom enterprise compliance quote)
- **License:** Apache-2.0 (`$0` local execution, zero third-party Python dependencies)

## What It Checks Offline

1. **Deterministic Unicode NFKD Normalizer:** Folds diacritics, Cyrillic/Latin homoglyphs, punctuation, and corporate legal suffixes.
2. **4-Metric Fuzzy Watchlist Matcher:** Scores entities using Levenshtein ratio, token Jaccard, character-bigram Sørensen–Dice, and American Soundex against built-in baseline records plus custom offline JSON or CSV OFAC/BIS watchlists.
3. **Strict IRS EIN/TIN & ISO 17442 LEI Validators:** Verifies 2-digit IRS EIN prefixes and formatting (`XX-XXXXXXX`), plus 20-character LEI `MOD-97-10` checksums (`remainder == 1`).
4. **Sanctioned Jurisdiction Screening:** Checks OFAC comprehensive embargoes (`CU`, `IR`, `KP`, `SY`, Crimea/Donetsk/Luhansk) and high-risk sectoral/BIS jurisdictions (`RU`, `BY`, `MM`, `VE`, etc.).
5. **FCRA §611 Adjudication Guard:** Blocks automated adverse action on fuzzy/unverified hits unless human secondary-identifier review is recorded (`15 U.S.C. §1681i`).

## Usage

```bash
quark kill clearscreen killers/clearscreen/sample_input.json --pretty
```

## Notices

> **UPL Disclaimer:** Informational sanctions and KYB pre-check output only. Not legal or compliance advice. Consult qualified OFAC/export/FCRA counsel before onboarding or blocking counterparties.

> Independent alternative; not affiliated with or endorsed by Castellum.AI.
