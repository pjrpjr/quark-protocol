# Tier-A Blind Review Protocol (`M-RCP-35` / `V2-OP-03`)

> **Axiom Anchors**: `MQ-04` (Incompressible Time Clocks), `MQ-12` (Licensed Human Professional Sign-Off)
> **Core Binding**: `V2-OP-03` (`TDA-03A`, `TDA-03C`)
> **UPL Notice**: This specification defines technical workflow and compensation-isolation controls. Platforms operating under `QXP/1.0` do **not** practice law, accounting, medicine, customs brokerage, or engineering; only independently licensed Tier-A professionals may issue regulated opinions or statutory stamps.

---

## 1. Objective: Strip 85% Clerical Waste, Buy Only Final Licensed Judgment

Regulated transactions (customs binding rulings, FTO patent clearance, medical ethics/clinical sign-off, CPA tax-credit attestation, PE microgrid/structural stamps, QP geological assays) fail financially when licensed professionals spend `85%` of billed hours chasing scattered PDFs, or fail legally when platforms pressure captive contractors into rubber-stamping borderline filings.

`M-RCP-35` solves both through structural decoupling and cryptographic blinding:
1. Pre-packaged deterministic bundles (`QXP` static parameters + `V2-OP-09` hardware hashes + `C2PA` evidence) eliminate clerical assembly overhead.
2. Licensed Tier-A professionals are engaged exclusively for the **final ~20 minutes of independent professional judgment** (`$650–$1,500/month` retainer tiers or per-packet fixed fees).

---

## 2. Five Mandatory Protocol Invariants

### 2.1 Official Public Registry Verification (`TDA-03A`)
Before routing any regulated review packet, the verifier must confirm active, unencumbered licensure directly against authoritative public registries (`$0` lookup):
- **Physicians**: `IMLC` (`https://www.imlcc.org/`) and state medical boards.
- **Professional Engineers (PE)**: `NCEES` (`https://ncees.org/`) and state PE boards.
- **CPAs**: `CPAverify` (`https://cpaverify.org/`).
- **Attorneys / Customs Brokers / FAA DER / EU QP**: State bar rosters, CBP licensed broker rosters, FAA/EASA directories.
- **Notarization & Cross-Border Authentication**: Remote Online Notarization (`RON`) via `Proof` (`https://www.proof.com/`, `$25–$75/doc`) and Hague `e-Apostille` executed directly by the real principal—never proxy video impersonation.

### 2.2 100% Compensation–Outcome Decoupling (`TDA-03C`)
- Fixed review compensation is funded upfront into third-party escrow (`V2-OP-14`) or `FBO` settlement (`V2-OP-05`) and **paid 100% in full whether the reviewer returns `PASS` or `REJECT`**.
- Contingent "pay-only-on-approval" fee structures for compliance sign-offs are strictly prohibited.

### 2.3 Blind Calibration: 5% Golden Traps & 15% Schelling-Point Overlap
- **5% Golden Traps**: `5.0%` of packets are pre-validated synthetic trap cases containing hidden regulatory defects (e.g., retired 2026 citations, missing `W-8BEN-E`, conflicting `UCC-1` liens, residential `RUO` destinations). Approving a trap triggers automated suspension and audit escalation.
- **15% Dual-Blind Schelling Overlap**: `15.0%` of packets route independently to two unlinked Tier-A reviewers; material divergence triggers tie-breaker review by a third senior practitioner.
- **Zero-Disk TEE Blind Workbench & Accessibility Guard**: Counterparty identities and downstream client bids are stripped to prevent disintermediation and bias. Copy-paste dumping is restricted while preserving explicit accessibility whitelists for hand-tremor or screen-reader practitioners.

### 2.4 Non-Exclusivity, Free Refusal Right & Labor Classification (`DOL FLSA` / `CA AB 5`)
- **Tier-A Independent Practitioners**: Must retain `100%` non-exclusive B2B status and an **unconditional right to refuse any packet** (`CA AB 5` / ABC-test compliance).
- **Fixed-Shift Operators & Apprentices**: Fixed-shift `1:4–1:8` embodied teleoperators and craft apprentices (`DOL FLSA 29 CFR Part 520`) must **never** be misclassified on `1099` contracts. All fixed-shift or apprentice labor requires licensed **`W-2` Payroll `EOR`** (`Gusto` `$49/mo + $6/person` or `Deel EOR` `$599/mo`) with full `Workers' Comp` coverage (`1.5%–6.5%`), zero scrap deductions, zero unpaid overtime, and zero non-compete clauses. Wave 0/1 bootstraps maintain `$0` full-time apprentice payroll until capital gates clear (`M11 >= $324k` + `$28k` reserve).

### 2.5 Former-Official Cooling-Off & 1-Second `MNPI` Guard
- Reviewers who previously held public regulatory office undergo **`18 U.S.C. § 207`** cooling-off checks prior to assignment.
- Live sessions enforce a **1-second `MNPI` (Material Non-Public Information) voice/text circuit breaker** that immediately terminates and seals sessions containing unredacted non-public market/regulatory leaks.
