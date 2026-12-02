# Phone-as-Oracle `C2PA` Physical Witnessing Specification (`V2-OP-10`)

> **Axiom Anchors**: `MQ-09` (Physical Isolation & Hardware Signing), `MQ-10` (Multi-Source Sensing & C2PA Witnessing)
> **Core Binding**: `V2-OP-10` (`TDA-10B`), `V2-OP-09` (`TDA-09A`), `V2-OP-05` / `V2-OP-06` (`M-RCP-07` Source Split)
> **Privacy & Redline Guard**: Phone-as-Oracle strictly enforces Track-2 public redlines—never intercept third-party SMS/OTP codes, never impersonate KYC identities, and never bind public multi-tenant servers to a maintainer's personal SIM or logged-in private browser.

---

## 1. Concept: Turning Hardware-Backed Smartphones into Verifiable Field Oracles

Remote B2B buyers, insurers, and laboratories cannot trust static uploaded JPEGs or self-reported PDFs (forged for `<$5` via generative AI). Conversely, shipping custom industrial sensor boxes to every warehouse or supplier on Day 1 breaks `$50,000` bootstrap economics.

**Phone-as-Oracle** bridges this gap using standard consumer smartphones equipped with hardware Secure Enclaves / StrongBox chips running open **`C2PA` Content Credentials** (`ProofMode` class), paying independent human witnesses **`$5–$50`** per verified field inspection or `$50` mystery audit receipt (`TDA-10B`).

---

## 2. Cryptographic & Physical Protocol Sequence

1. **Challenge Issuance**:
   - The verification task issues an unpredictable **15-second randomized challenge gesture + unique cryptographic nonce** (e.g., holding a standardized reference placard, barcode, or specific physical orientation next to the inspected lot/facility).
2. **On-Device Hardware Capture (`<= 15s`)**:
   - Capture executes strictly inside a hardware-backed `C2PA` camera pipeline (`https://contentcredentials.org/`).
   - Generated manifest binds:
     - Raw media `SHA-256` digest signed by device hardware attestation keys,
     - Synchronized UTC timestamp,
     - GNSS / cellular / Wi-Fi locality consistency check,
     - Optional ambient mains **ENF (Electric Network Frequency)** phase correlation (`V2-OP-09` / `TDA-09A`) verifying real-time utility grid presence.
3. **Edge Privacy & Trespass Sanitization**:
   - Prior to upload or `FBO` payout release, on-device/TEE redaction automatically blurs **bystander faces and unrelated vehicle license plates**.
   - Tasks are restricted exclusively to public viewpoints, consented merchant storefronts, or authorized receiving docks—zero private property trespass.
4. **Canary & Triangulation Modes (`TDA-10B`)**:
   - **`$1` Canary Probes**: Low-cost live order/receipt probes testing supplier fulfillment honesty 48 hours ahead of bulk capital commitment.
   - **`$50` Mystery Audits**: Unannounced physical verification of inventory, signage, and facility status.
   - **Orbital & Lab Cross-Check**: Cross-validated against open orbital SAR (`ESA Copernicus`, `Umbra Space CC BY 4.0`—retaining zero extra DRM/technical restrictions), `NOAA / NEXRAD` weather feeds, and `ISO/IEC 17025` blind split assays (`TDA-10A`).

---

## 3. Non-Custodial Settlement (`V2-OP-05` / `V2-OP-06`)

- Approved receipts trigger immediate **`$0` platform-custody** payouts (`$5–$50` per accepted inspection) via licensed `MoR` / `Stripe Connect` / `ACH` / `Base USDC + HTTP x402` source splits.
- `C2PA` witness manifests act solely as objective verification evidence (`V2-OP-14` escrow trigger); they never replace `camt.053` bank settlement proof.
- Any `1`-bit break in the `C2PA` signature chain or ENF phase mismatch rejects signing within **`0.1` seconds** and blocks disbursement.

---

## 4. Strict Track-2 Isolation & Forbidden Uses

1. **Zero OTP / SIM Resale**: Oracle devices perform optical/sensor attestation only. `3GPP NTN` and oracle nodes must never receive, forward, or monetize SMS, voice, or email OTP codes for third parties.
2. **Zero Proxy KYC**: Witnesses verify physical goods/locations—never stand in for third-party identity verification or biometric liveness checks.
3. **Zero Personal Cloud Binding**: Maintain strict air-gap separation between personal devices used by maintainers/operators for Track-1 own-account operations and any public multi-tenant oracle API.
