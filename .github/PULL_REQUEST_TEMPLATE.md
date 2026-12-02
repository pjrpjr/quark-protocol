## Summary
<!-- Describe what this PR adds or updates (e.g., new static TDA adapter, killer enhancement, documentation fix). -->

## Related Specs / Issues
- Target `V2-OP` & `MQ` Anchor(s): <!-- e.g., V2-OP-02 / MQ-02, MQ-04 -->
- TDA ID (if applicable): <!-- e.g., TDA-02A -->

## LH-100 & Constitutional Gate Checklist
- [ ] **Pure-Static TDA Schema**: If adding/editing `spec/tda/*.json`, uses **only** the exact 18 top-level keys in `spec/tda_schema.json`.
- [ ] **Zero Second-Gen Glue / Executable Logic**: Zero forbidden keys (`code`, `script`, `python`, `exec`, `eval`, `state_machine`, `transitions`, `branch_logic`, `private_settlement`, `bypass_pillar`, `override_mq`, `workflow_steps`, `shell`, `sql`, `lambda`, `handler`) and zero embedded code snippets.
- [ ] **Immutable Axioms & Three Pillars**: Does not modify `spec/mq16.json`; `pillar_dependencies.waivable` is `false` with `V2-OP-05`, `V2-OP-09`, and `V2-OP-14` preserved.
- [ ] **2026 Active Portals Only**: Zero references to `IRS FIRE`, `Lemon Squeezy`, `Mercury Treasury` (Wave 0/1), active `Section 321` reliance, `19 CFR 177.9`, or `Form 5106` broker/PO-Box substitution; zero residential RUO, office lithium/grinding, unprepaid LFP, `1099` teleop/apprentice misclassification, NTN SMS/OTP, food tracers, or `§ 170` commercial deductions.
- [ ] **Pure Stdlib Python 3.12+**: Zero third-party imports in `killers/`, `quark_cli/`, or `tests/`.
- [ ] **Repository Hygiene & Disclaimers**: Zero secrets/tokens/cookies, zero local home paths, zero raw PAN/CVV/PII; explicit UPL disclaimer and `"Independent alternative; not affiliated with or endorsed by ..."` notice preserved.

## Verification Results
```sh
python3 -E -s -B -W error -m quark_cli lh100 spec/tda/
python3 -E -s -B -W error -m quark_cli check --strict
python3 -I -B -W error -m unittest discover -s tests -t . -v
sh -n install.sh
```

## M-RCP-07 20% Maintainer Royalty Attestation (Optional for New TDA Authors)
- [ ] I confirm this TDA contribution is original under Apache-2.0, maintains `platform_fund_custody_usd: 0` and `maintainer_share_pct: 20`, and I commit to active parameter maintenance (subject to off-repo `W-9` / `W-8BEN-E` onboarding and `IRS IRIS` 45-day TCC compliance).
