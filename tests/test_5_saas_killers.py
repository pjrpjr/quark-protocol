"""Comprehensive unit tests for all 5 offline SaaS killer verifiers."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import killers  # noqa: E402
from killers import _common, cleansbom, clearscreen, dutyslice, privacysbom, tariffguard  # noqa: E402


class TestCommonAndRegistry(unittest.TestCase):
    def test_registry_and_metadata(self) -> None:
        expected = {
            "dutyslice": "Zonos",
            "cleansbom": "FOSSA",
            "clearscreen": "Castellum.AI",
            "tariffguard": "Avalara Cross-Border",
            "privacysbom": "OneTrust Data Mapping",
        }
        self.assertEqual(set(killers.REGISTRY.keys()), set(expected.keys()))
        for slug, incumbent in expected.items():
            entry = killers.REGISTRY[slug]
            self.assertEqual(entry["slug"], slug)
            self.assertEqual(entry["incumbent"], incumbent)
            self.assertTrue(entry["incumbent_pricing_url"].startswith("https://"))
            self.assertTrue(callable(entry["run"]))
            self.assertEqual(
                _common.independent_alternative_notice(incumbent),
                f"Independent alternative; not affiliated with or endorsed by {incumbent}.",
            )

    def test_unknown_slug_raises(self) -> None:
        with self.assertRaises(ValueError):
            killers.run_killer("nonexistent-killer", {})

    def test_sha256_receipt_determinism_excludes_timestamp(self) -> None:
        sample = json.loads((REPO_ROOT / "killers" / "dutyslice" / "sample_input.json").read_text(encoding="utf-8"))
        with mock.patch("killers._common.utc_now_iso", return_value="2026-12-01T00:00:00Z"):
            r1 = killers.run_killer("dutyslice", sample)
        with mock.patch("killers._common.utc_now_iso", return_value="2026-12-02T23:59:59Z"):
            r2 = killers.run_killer("dutyslice", sample)

        self.assertNotEqual(r1["evaluated_at_utc"], r2["evaluated_at_utc"])
        self.assertEqual(r1["deterministic_inputs_hash"], r2["deterministic_inputs_hash"])
        self.assertEqual(r1["sha256_receipt"], r2["sha256_receipt"])
        self.assertEqual(len(r1["sha256_receipt"]), 64)
        self.assertIn("NOT LEGAL", r1["upl_disclaimer"])
        self.assertEqual(
            r1["independent_alternative_notice"],
            "Independent alternative; not affiliated with or endorsed by Zonos.",
        )

    def test_canonical_sha256_key_order_invariant(self) -> None:
        a = {"b": [1, 2], "a": {"z": True, "y": "ok"}}
        b = {"a": {"y": "ok", "z": True}, "b": [1, 2]}
        self.assertEqual(_common.canonical_sha256_receipt(a), _common.canonical_sha256_receipt(b))

    def test_upgrade_live_block_and_env_overrides(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"QUARK_GATEWAY_URL", "QUARK_MCP_URL", "QUARK_CRUCIBLE_URL", "QUARK_LLMS_TXT_URL"}
        }
        with mock.patch.dict(os.environ, clean_env, clear=True):
            block = _common.build_upgrade_live_block("dutyslice")
            self.assertIn("/mcp", block["mcp_url"])
            self.assertIn("/llms.txt", block["llms_txt_url"])
            self.assertIn("/crucible", block["crucible_url"])
            self.assertEqual(block["bounty_crucible_price_usd"], 49)

        with mock.patch.dict(
            os.environ,
            {
                "QUARK_GATEWAY_URL": "https://custom.gateway.example/",
                "QUARK_MCP_URL": "https://mcp.override.example/rpc",
                "QUARK_CRUCIBLE_URL": "https://crucible.override.example/bounty",
            },
            clear=False,
        ):
            sample = json.loads((REPO_ROOT / "killers" / "cleansbom" / "sample_input.json").read_text(encoding="utf-8"))
            res = killers.run_killer("cleansbom", sample, upgrade_live=True)
            up = res["upgrade_live"]
            self.assertEqual(up["gateway_base_url"], "https://custom.gateway.example")
            self.assertEqual(up["mcp_url"], "https://mcp.override.example/rpc")
            self.assertEqual(up["llms_txt_url"], "https://custom.gateway.example/llms.txt")
            self.assertEqual(up["crucible_url"], "https://crucible.override.example/bounty")

        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch("killers._common.get_repo_root", return_value=Path(tmpdir)):
                with mock.patch.dict(os.environ, clean_env, clear=True):
                    fb = _common.build_upgrade_live_block("tariffguard")
                    self.assertEqual(fb["gateway_base_url"], "https://raf.fastmesh.dev")
                    self.assertEqual(fb["endpoints_source"], "default_fallback")


class TestDutySlice(unittest.TestCase):
    def test_us_formal_ocean_mpf_hmf_and_tariff_stack(self) -> None:
        sample = json.loads((REPO_ROOT / "killers" / "dutyslice" / "sample_input.json").read_text(encoding="utf-8"))
        res = dutyslice.run(sample)
        s = res["summary"]
        self.assertEqual(s["compliance_status"], "COMPLIANT")
        self.assertEqual(s["entry_type"], "formal")
        self.assertEqual(s["customs_value_usd"], 5350.0)
        # MPF formal min $32.71 (5350 * 0.003464 = 18.53 < 32.71 -> clamped to 32.71)
        self.assertEqual(s["fees_usd"]["mpf_applied"], 32.71)
        # HMF ocean 0.125% of 5350 = 6.69
        self.assertEqual(s["fees_usd"]["hmf_applied"], 6.69)
        self.assertGreater(s["duty_breakdown_usd"]["section_301"], 0.0)
        self.assertGreater(s["duty_breakdown_usd"]["reciprocal"], 0.0)
        self.assertGreater(s["duty_breakdown_usd"]["ieepa"], 0.0)
        self.assertTrue(s["form_5106"]["compliant"])

    def test_us_mpf_max_cap_and_informal_ref(self) -> None:
        high_val = {
            "destination_country": "US",
            "transport_mode": "air",
            "importer_of_record": {
                "street": "100 Main St",
                "city": "Austin",
                "postal_code": "78701",
            },
            "items": [{"hs_code": "8471.50.01.50", "origin_country": "TW", "customs_value_usd": 300000.0}],
        }
        res_hi = dutyslice.run(high_val)
        self.assertEqual(res_hi["summary"]["fees_usd"]["mpf_applied"], 634.62)
        self.assertEqual(res_hi["summary"]["fees_usd"]["hmf_applied"], 0.0)

        low_val = {
            "destination_country": "US",
            "transport_mode": "air",
            "importer_of_record": {
                "street": "100 Main St",
                "city": "Austin",
                "postal_code": "78701",
            },
            "items": [{"hs_code": "6109.10.00.12", "origin_country": "CN", "customs_value_usd": 120.0}],
        }
        res_lo = dutyslice.run(low_val)
        self.assertEqual(res_lo["summary"]["entry_type"], "informal")
        self.assertEqual(res_lo["summary"]["fees_usd"]["mpf_applied"], 2.62)

    def test_us_suspended_de_minimis_and_form_5106_rejections(self) -> None:
        bad_payload = {
            "destination_country": "US",
            "claim_de_minimis": True,
            "entry_type": "formal",
            "importer_of_record": {
                "name": "Acme c/o Fast Customs Broker",
                "street": "P.O. Box 4412",
                "city": "Miami",
                "postal_code": "33101",
                "is_broker_address": True,
            },
            "items": [{"hs_code": "8517.13.00.00", "origin_country": "CN", "customs_value_usd": 450.0}],
        }
        res = dutyslice.run(bad_payload)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("US_DE_MINIMIS_SUSPENDED", codes)
        self.assertIn("FORM_5106_NON_COMPLIANT", codes)
        self.assertFalse(res["summary"]["form_5106"]["compliant"])
        self.assertEqual(res["summary"]["compliance_status"], "NON_COMPLIANT")

    def test_eu_all_27_vat_rates_and_eur_3_per_hs_line(self) -> None:
        self.assertEqual(len(dutyslice.EU_VAT_RATES), 27)
        for member_state, vat_rate in dutyslice.EU_VAT_RATES.items():
            res = dutyslice.run(
                {
                    "destination_country": member_state,
                    "items": [
                        {"hs_code": "8518.30.00", "customs_value_eur": 40.0},
                        {"hs_code": "6109.10.00", "customs_value_eur": 35.0},
                        {"hs_code": "6109.10.00", "customs_value_eur": 25.0},
                    ],
                }
            )
            s = res["summary"]
            self.assertEqual(s["vat_rate_pct"], vat_rate)
            self.assertTrue(s["low_value_under_150_eur"])
            self.assertEqual(s["distinct_hs_lines"], 2)
            self.assertEqual(s["customs_duty_eur"], 6.0)
            self.assertEqual(s["import_vat_eur"], round(106.0 * (vat_rate / 100.0), 2))

        # Greece EL alias + >= EUR 150 consignment
        el_res = dutyslice.run(
            {
                "destination_country": "EL",
                "items": [{"hs_code": "6403.99.98", "customs_value_eur": 200.0, "eu_duty_rate_pct": 16.9}],
            }
        )
        self.assertEqual(el_res["summary"]["destination_country"], "GR")
        self.assertFalse(el_res["summary"]["eur_3_per_hs_line_applied"])
        self.assertEqual(el_res["summary"]["customs_duty_eur"], 33.8)


class TestCleanSBOM(unittest.TestCase):
    def test_recursive_descent_expression_evaluator(self) -> None:
        self.assertEqual(cleansbom.evaluate_license_expression("GPL-3.0-only OR MIT").tier, "PERMISSIVE")
        self.assertEqual(cleansbom.evaluate_license_expression("(MIT OR Apache-2.0) AND AGPL-3.0-only").tier, "CRITICAL")
        self.assertEqual(
            cleansbom.evaluate_license_expression("GPL-2.0-only WITH Classpath-exception-2.0").tier,
            "MEDIUM",
        )
        self.assertEqual(
            cleansbom.evaluate_license_expression("Apache-2.0 WITH LLVM-exception").tier,
            "PERMISSIVE",
        )
        self.assertEqual(cleansbom.evaluate_license_expression("BSL-1.0").tier, "PERMISSIVE")
        self.assertEqual(cleansbom.evaluate_license_expression("BUSL-1.1").tier, "MEDIUM")
        self.assertEqual(cleansbom.evaluate_license_expression("NOASSERTION").tier, "UNKNOWN")
        self.assertEqual(cleansbom.evaluate_license_expression("((broken").tier, "UNKNOWN")

    def test_cyclonedx_saas_network_blocker_and_spdx_pass(self) -> None:
        sample = json.loads((REPO_ROOT / "killers" / "cleansbom" / "sample_input.json").read_text(encoding="utf-8"))
        res = cleansbom.run(sample)
        self.assertEqual(res["summary"]["sbom_format"], "CycloneDX")
        self.assertEqual(res["summary"]["verdict"], "MA_BLOCKER")
        self.assertIn("legacy-kv-engine@0.9.4", res["summary"]["blocker_components"])

        spdx_clean = {
            "distribution_context": "distributed_binary",
            "sbom": {
                "spdxVersion": "SPDX-2.3",
                "SPDXID": "SPDXRef-DOCUMENT",
                "packages": [
                    {"name": "core-lib", "versionInfo": "1.0.0", "licenseConcluded": "Apache-2.0 OR GPL-3.0-only"},
                    {"name": "boost-math", "versionInfo": "1.85.0", "licenseDeclared": "BSL-1.0"},
                ],
            },
        }
        clean_res = cleansbom.run(spdx_clean)
        self.assertEqual(clean_res["summary"]["sbom_format"], "SPDX")
        self.assertEqual(clean_res["summary"]["verdict"], "PASS")

    def test_distribution_context_matrix(self) -> None:
        gpl_sbom = {
            "spdxVersion": "SPDX-2.2",
            "packages": [{"name": "codec", "versionInfo": "3.1", "licenseConcluded": "GPL-3.0-only"}],
        }
        self.assertEqual(
            cleansbom.run({"distribution_context": "distributed_binary", "sbom": gpl_sbom})["summary"]["verdict"],
            "MA_BLOCKER",
        )
        self.assertEqual(
            cleansbom.run({"distribution_context": "saas_network", "sbom": gpl_sbom})["summary"]["verdict"],
            "REVIEW_REQUIRED",
        )
        self.assertEqual(
            cleansbom.run({"distribution_context": "internal_only", "sbom": gpl_sbom})["summary"]["verdict"],
            "REVIEW_REQUIRED",
        )

        lgpl_sbom = {
            "spdxVersion": "SPDX-2.3",
            "packages": [{"name": "dyn-lib", "versionInfo": "2.1", "licenseConcluded": "LGPL-2.1-only"}],
        }
        self.assertEqual(
            cleansbom.run({"distribution_context": "internal_only", "sbom": lgpl_sbom})["summary"]["verdict"],
            "PASS",
        )
        self.assertEqual(
            cleansbom.run({"distribution_context": "distributed_binary", "sbom": lgpl_sbom})["summary"]["verdict"],
            "REVIEW_REQUIRED",
        )


class TestClearScreen(unittest.TestCase):
    def test_nfkd_homoglyph_and_multi_metric_match(self) -> None:
        norm = clearscreen.normalize_nfkd("Sbérbаnk PJSC", strip_corp_suffixes=True)
        self.assertEqual(norm, "sberbank")

        sample = json.loads((REPO_ROOT / "killers" / "clearscreen" / "sample_input.json").read_text(encoding="utf-8"))
        res = clearscreen.run(sample)
        s = res["summary"]
        self.assertEqual(s["screening_status"], "HOLD_MATCH_REVIEW")
        self.assertGreaterEqual(s["match_count"], 1)
        m0 = s["matches"][0]["metrics"]
        for metric_key in ("levenshtein_ratio", "token_jaccard", "bigram_dice", "soundex_similarity", "composite_score"):
            self.assertIn(metric_key, m0)
        self.assertTrue(s["ein_tin_validation"]["valid"])
        self.assertTrue(s["lei_validation"]["valid"])
        self.assertTrue(s["fcra_611_guard"]["auto_adverse_action_blocked"])
        self.assertTrue(s["fcra_611_guard"]["requires_human_adjudication"])

    def test_custom_watchlist_csv_invalid_ein_lei_and_sanctions(self) -> None:
        bad = {
            "entity": {
                "name": "Evil Proxy LLC",
                "country": "IR",
                "ein": "07-1234567",
                "lei": "5493001KJTIIGC8Y1R99",
            },
            "watchlist_csv": "id,list_type,program,name,aliases,country\nCSV-1,OFAC_SDN,IRAN,Evil Proxy Holding,Evil Proxy LLC,IR\n",
        }
        res = clearscreen.run(bad)
        s = res["summary"]
        self.assertFalse(s["ein_tin_validation"]["valid"])
        self.assertFalse(s["lei_validation"]["valid"])
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("WATCHLIST_ENTITY_MATCH", codes)
        self.assertIn("SANCTIONED_JURISDICTION_COMPREHENSIVE", codes)
        self.assertIn("INVALID_EIN_TIN", codes)
        self.assertIn("INVALID_ISO17442_LEI", codes)

    def test_clear_verified_entity(self) -> None:
        ok = {
            "entity": {
                "name": "Northstar Precision Bearings Inc.",
                "country": "US",
                "ein": "45-3829104",
                "lei": "5493001KJTIIGC8Y1R12",
            }
        }
        res = clearscreen.run(ok)
        self.assertEqual(res["summary"]["screening_status"], "CLEAR")
        self.assertEqual(res["summary"]["match_count"], 0)


class TestTariffGuard(unittest.TestCase):
    def test_happy_eruling_and_dual_base_roo_pass(self) -> None:
        sample = json.loads((REPO_ROOT / "killers" / "tariffguard" / "sample_input.json").read_text(encoding="utf-8"))
        res = tariffguard.run(sample)
        s = res["summary"]
        self.assertTrue(s["hs_validation"]["valid"])
        self.assertEqual(s["hs_validation"]["precision"], "HTS-10")
        self.assertTrue(s["rules_of_origin"]["cth_4digit_passed"])
        self.assertTrue(s["rules_of_origin"]["ctsh_6digit_passed"])
        # AV=100, VNM=24 => Build-Down = 76%; VOM=52 => Build-Up = 52%
        self.assertEqual(s["rules_of_origin"]["rvc_build_down_pct"], 76.0)
        self.assertEqual(s["rules_of_origin"]["rvc_build_up_pct"], 52.0)
        self.assertFalse(s["rules_of_origin"]["transshipment_flag"])

    def test_19_cfr_177_9_trap_bad_hts_and_transshipment_flag(self) -> None:
        bad = {
            "hts_code": "7701.10.00.00",
            "origin_country": "VN",
            "ruling_citation": "19 CFR 177.9",
            "ruling_modified_or_revoked": True,
            "eruling_number": "BAD-RULING",
            "rules_of_origin": {
                "adjusted_value_usd": 100.0,
                "manufacturing_operations": ["repackaging", "relabeling"],
                "materials": [
                    {
                        "description": "Imported finished subassembly",
                        "hs_code": "7701.10.99.00",
                        "originating": False,
                        "origin_country": "CN",
                        "value_usd": 82.0,
                    },
                    {
                        "description": "Local cardboard box",
                        "hs_code": "4819.10.00.00",
                        "originating": True,
                        "origin_country": "VN",
                        "value_usd": 5.0,
                    },
                ],
            },
        }
        res = tariffguard.run(bad)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("INVALID_HTS_HS_CODE", codes)
        self.assertIn("LEGACY_19_CFR_177_9_REVOKED_RULING", codes)
        self.assertIn("ERULING_FORMAT_INVALID", codes)
        self.assertIn("ROO_CTH_TARIFF_SHIFT_FAILED", codes)
        self.assertIn("ROO_CTSH_TARIFF_SHIFT_FAILED", codes)
        self.assertIn("ROO_RVC_THRESHOLD_FAILED", codes)
        self.assertIn("SIMPLE_ASSEMBLY_TRANSSHIPMENT_RISK", codes)
        self.assertEqual(res["summary"]["status"], "BLOCKED")


class TestPrivacySBOM(unittest.TestCase):
    def test_hipaa_18_catalog_and_zero_raw_pii_echo(self) -> None:
        self.assertEqual(len(privacysbom.HIPAA_SAFE_HARBOR_18), 18)
        self.assertEqual(len(privacysbom.HIPAA_RESTRICTED_ZIP3_LT_20K), 17)

        raw_pan = "4532-0151-1283-0366"  # Valid Luhn test PAN
        raw_pan_digits = "4532015112830366"
        self.assertTrue(privacysbom.luhn_valid(raw_pan_digits))
        raw_ssn = "123-45-6789"
        raw_email = "patient.zero@clinic.example"
        raw_ip = "192.0.2.44"
        raw_phone = "555-867-5309"
        raw_dob = "1931-04-19"
        raw_zip = "03604"  # Restricted 3-digit prefix 036 + 5-digit ZIP

        payload = {
            "reference_year": 2026,
            "fields": [
                {"name": "card_number", "encrypted": False, "tokenized": False},
                {"name": "cvv", "encrypted": True, "tokenized": False},
            ],
            "sample_records": [
                {
                    "card_number": raw_pan,
                    "cvv": "202",
                    "ssn": raw_ssn,
                    "email": raw_email,
                    "ip_address": raw_ip,
                    "phone": raw_phone,
                    "dob": raw_dob,
                    "zip_code": raw_zip,
                    "age": 95,
                }
            ],
            "transfers": [
                {"source_region": "EU", "dest_region": "CN", "mechanism": "none", "tia_completed": False},
                {"source_region": "EU", "dest_region": "US", "mechanism": "scc", "tia_completed": True},
            ],
        }
        res = privacysbom.run(payload)
        serialized = json.dumps(res)

        # CRITICAL: zero raw PII echoed anywhere in output
        for secret in (raw_pan, raw_pan_digits, raw_ssn, raw_email, raw_ip, raw_phone, raw_dob, raw_zip):
            self.assertNotIn(secret, serialized, f"Raw PII leaked into output: {secret}")

        # Verify 2026 timestamp/year wasn't mangled by 3-digit CVV '202'
        self.assertIn("2026-", res["evaluated_at_utc"])

        s = res["summary"]
        self.assertEqual(s["status"], "CRITICAL_EXPOSURE")
        self.assertTrue(s["pci_dss_redline"]["redline_triggered"])
        self.assertGreaterEqual(s["hipaa_safe_harbor"]["restricted_zip3_lt_20k_count"], 1)
        self.assertGreaterEqual(s["hipaa_safe_harbor"]["age_over_89_count"], 1)

        codes = {f["code"] for f in res["findings"]}
        self.assertIn("PCI_DSS_PAN_EXPOSURE", codes)
        self.assertIn("PCI_DSS_CVV_PROHIBITED_STORAGE", codes)
        self.assertIn("HIPAA_SSN_EXPOSURE", codes)
        self.assertIn("HIPAA_RESTRICTED_ZIP3_LT_20K", codes)
        self.assertIn("HIPAA_AGE_OVER_89_EXPOSURE", codes)
        self.assertIn("CROSS_BORDER_TRANSFER_GAP", codes)

    def test_clean_non_pii_payload(self) -> None:
        clean = {
            "fields": [{"name": "sku_id", "encrypted": True, "tokenized": True}],
            "sample_records": [{"sku_id": "SKU-900", "quantity": 12}],
            "transfers": [{"source_region": "EU", "dest_region": "UK", "mechanism": "adequacy", "tia_completed": True}],
        }
        res = privacysbom.run(clean)
        self.assertEqual(res["summary"]["status"], "CLEAN")
        self.assertFalse(res["summary"]["pci_dss_redline"]["redline_triggered"])


if __name__ == "__main__":
    unittest.main()
