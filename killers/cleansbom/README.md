# CleanSBOM

**Offline SPDX 2.2/2.3 & CycloneDX 1.4–1.6 License Expression Evaluator and M&A Contagion Gate**

- **Slug:** `cleansbom`
- **Incumbent Replaced:** FOSSA (`https://fossa.com/pricing` — free 25 devs / 5 repos cap; enterprise custom quote ~$15k–$45k+/yr market)
- **License:** Apache-2.0 (`$0` local execution, zero third-party Python dependencies)

## What It Checks Offline

1. **Real SBOM Parsers:** Parses SPDX JSON (`2.2` / `2.3`) and CycloneDX JSON (`1.4` / `1.5` / `1.6`).
2. **Recursive-Descent SPDX Evaluator:** Evaluates compound `AND`, `OR`, `WITH` exceptions, parentheses `()`, `NOASSERTION`, and `LicenseRef-*` expressions (`OR` selects minimum-contagion option; `AND` propagates worst-case obligation; recognizes `Classpath-exception-2.0`, `LLVM-exception`, etc.).
3. **M&A Contagion Risk Classifier:**
   - **CRITICAL:** `AGPL-*`, `SSPL-1.0`
   - **HIGH:** `GPL-*`, `EUPL-*`, `OSL-3.0`, `CPAL-1.0`
   - **MEDIUM:** `LGPL-*`, `MPL-2.0`, `BUSL-1.1` / `BSL-1.1`, `EPL-*` (distinguishes Boost `BSL-1.0` permissive!)
   - **PERMISSIVE:** `MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `Unlicense`, `0BSD`, `Zlib`, `BSL-1.0`
   - **UNKNOWN:** `NOASSERTION`, `NONE`, unrecognized IDs
4. **Distribution Context Gate (`saas_network`, `distributed_binary`, `internal_only`):** Outputs `PASS`, `REVIEW_REQUIRED`, or `MA_BLOCKER`.

## Usage

```bash
quark kill cleansbom killers/cleansbom/sample_input.json --pretty
```

## Notices

> **UPL Disclaimer:** Informational open-source license diligence pre-check output only. Not legal advice. Consult qualified IP/M&A counsel before signing reps & warranties.

> Independent alternative; not affiliated with or endorsed by FOSSA.
