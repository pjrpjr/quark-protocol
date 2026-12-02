"""TariffGuard — Offline HTS-10/HS-6 validator, 2026 reclassification alerts & dual-base Rules of Origin."""

from __future__ import annotations

import re
from typing import Any

from .._common import wrap_result

SLUG = "tariffguard"
TOOL_NAME = "TariffGuard"
INCUMBENT = "Avalara Cross-Border"
INCUMBENT_PRICING_URL = "https://www.avalara.com/us/en/products/international.html"

# Section 232 high-scrutiny HS chapters (steel, iron/steel articles, aluminum, autos/parts)
SECTION_232_CHAPTERS: dict[str, str] = {
    "72": "Iron and steel (Section 232 25% duty & derivative scrutiny)",
    "73": "Articles of iron or steel (Section 232 derivative & fastener scrutiny)",
    "76": "Aluminum and articles thereof (Section 232 25% duty & derivative scrutiny)",
    "87": "Motor vehicles and parts (Section 232 automotive scrutiny)",
}

# Section 301 high-scrutiny chapters for CN/HK origins & transshipment verification
SECTION_301_CHAPTERS: frozenset[str] = frozenset({
    "28", "29", "38", "39", "40", "42", "44", "48",
    "61", "62", "63", "64", "69", "70", "72", "73", "76",
    "82", "83", "84", "85", "87", "90", "94", "95",
})

# 2026 High-Scrutiny / Reclassification Watch Headings (4-digit)
RECLASSIFICATION_2026_HEADINGS: dict[str, str] = {
    "8507": "Lithium-ion batteries & ESS modules (2026 Section 301 25%-100% + battery reclassification risk)",
    "8541": "Solar cells, PV modules & LEDs (2026 Section 301 50% + AD/CVD circumvention audit)",
    "8542": "Electronic integrated circuits / semiconductors (2026 Section 301 50% + BIS dual-use scrutiny)",
    "8471": "ADP machines / AI compute servers (2026 GPU/server classification & origin scrutiny)",
    "8703": "Passenger motor vehicles / EVs (2026 Section 301 100% + Section 232 + USMCA LVC audit)",
    "8708": "Automotive parts & EV drivetrains (2026 Section 232/301 derivative scrutiny)",
    "8806": "Unmanned aircraft / drones (2026 Section 301 + NDAA/BIS scrutiny)",
    "9018": "Medical instruments & syringes (2026 Section 301 heightened rate enforcement)",
    "3926": "Other articles of plastics (frequent misclassification trap for smart/IoT enclosures)",
    "7326": "Other articles of iron or steel (frequent Section 232 derivative misclassification trap)",
}

TRANSSHIPMENT_WATCH_COUNTRIES: frozenset[str] = frozenset({
    "VN", "MX", "MY", "TH", "KH", "ID", "IN", "PH", "TR", "KR", "TW",
})

SIMPLE_ASSEMBLY_OPS: frozenset[str] = frozenset({
    "repackaging",
    "relabeling",
    "sorting",
    "grading",
    "simple_assembly",
    "screwdriver_assembly",
    "kit_packing",
    "packaging",
    "testing_only",
    "dilution",
    "cleaning",
    "labeling",
})

SUBSTANTIVE_MANUFACTURING_OPS: frozenset[str] = frozenset({
    "pcb_smt_assembly",
    "wafer_fabrication",
    "die_bonding",
    "cnc_machining",
    "forging",
    "casting",
    "chemical_synthesis",
    "injection_molding",
    "stamping_and_welding",
    "weaving",
    "knitting",
    "cell_manufacturing",
    "firmware_and_calibration",
})

_ERULING_RE = re.compile(r"^(?:N\d{6}|NY\s?[A-Z]?\d{5,6}|HQ\s?[HW]?\d{6})$", re.IGNORECASE)


def validate_hs_code(raw_code: Any) -> dict[str, Any]:
    """Validate HS-6 / HTS-8 / HTS-10 classification code format and chapter range."""
    raw = str(raw_code or "").strip()
    digits = re.sub(r"[^0-9]", "", raw)
    reasons: list[str] = []

    if not digits:
        reasons.append("missing_hs_code")
    elif len(digits) not in {6, 8, 10}:
        reasons.append(f"invalid_digit_length:{len(digits)}_expected_6_8_or_10")
    if re.search(r"[^0-9.\s-]", raw):
        reasons.append("non_numeric_characters_in_hs_code")

    chapter = digits[:2] if len(digits) >= 2 else ""
    heading = digits[:4] if len(digits) >= 4 else ""
    subheading = digits[:6] if len(digits) >= 6 else ""
    if chapter:
        ch_num = int(chapter)
        if ch_num < 1 or ch_num > 99 or chapter == "77":
            reasons.append(f"invalid_or_reserved_hs_chapter:{chapter}")

    formatted = raw
    if len(digits) == 10:
        formatted = f"{digits[:4]}.{digits[4:6]}.{digits[6:10]}"
    elif len(digits) == 8:
        formatted = f"{digits[:4]}.{digits[4:6]}.{digits[6:8]}"
    elif len(digits) == 6:
        formatted = f"{digits[:4]}.{digits[4:6]}"

    return {
        "raw": raw,
        "digits": digits,
        "formatted": formatted,
        "precision": f"HTS-{len(digits)}" if len(digits) in {8, 10} else (f"HS-{len(digits)}" if digits else "INVALID"),
        "chapter": chapter,
        "heading": heading,
        "subheading": subheading,
        "valid": len(reasons) == 0,
        "reasons": reasons,
    }


def _evaluate_rulings(payload: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    ruling_citation = str(payload.get("ruling_citation") or payload.get("cfr_citation") or "").strip()
    eruling_num = str(payload.get("eruling_number") or payload.get("binding_ruling_number") or "").strip()
    ruling_year = payload.get("ruling_year")
    revoked = bool(payload.get("ruling_modified_or_revoked", False))
    legacy_177_9 = bool(payload.get("legacy_177_9_reliance", False)) or ("177.9" in ruling_citation)
    cross_verified = bool(payload.get("eruling_verified_in_cross", False))
    facts_identical = payload.get("merchandise_facts_match", True)

    if revoked:
        findings.append(
            {
                "code": "LEGACY_19_CFR_177_9_REVOKED_RULING",
                "severity": "CRITICAL",
                "message": (
                    "Cited customs ruling is flagged as modified or revoked under 19 U.S.C. §1625(c) / "
                    "19 CFR 177.12. Reliance under 19 CFR 177.9 is invalid."
                ),
            }
        )
    elif legacy_177_9:
        findings.append(
            {
                "code": "LEGACY_19_CFR_177_9_TRAP",
                "severity": "HIGH",
                "message": (
                    "Legacy 19 CFR 177.9 reliance detected: verify active status in CBP CROSS, "
                    "confirm exact factual/material match, and layer post-2026 Chapter 99 tariffs separately."
                ),
            }
        )

    eruling_format_valid = bool(_ERULING_RE.match(eruling_num)) if eruling_num else None
    if eruling_num:
        if not eruling_format_valid:
            findings.append(
                {
                    "code": "ERULING_FORMAT_INVALID",
                    "severity": "HIGH",
                    "eruling_number": eruling_num,
                    "message": (
                        f"CBP eRuling identifier {eruling_num!r} does not match NY/HQ binding ruling format "
                        "(e.g. N334512 or HQ H321456)."
                    ),
                }
            )
        else:
            if not cross_verified or not facts_identical:
                findings.append(
                    {
                        "code": "ERULING_REVALIDATION_REQUIRED",
                        "severity": "HIGH",
                        "eruling_number": eruling_num,
                        "message": (
                            f"CBP eRuling {eruling_num} requires CBP CROSS active-status verification and "
                            "identical-merchandise confirmation before relying at entry."
                        ),
                    }
                )
            else:
                findings.append(
                    {
                        "code": "ERULING_OVERLAY_NOTICE",
                        "severity": "INFO",
                        "eruling_number": eruling_num,
                        "message": (
                            f"CBP eRuling {eruling_num} verified; note that MFN classification rulings "
                            "do NOT exempt entries from Chapter 99 Section 301/232/IEEPA/Reciprocal tariffs."
                        ),
                    }
                )

    if isinstance(ruling_year, int) and ruling_year < 2025:
        findings.append(
            {
                "code": "PRE_2025_RULING_REVIEW",
                "severity": "MEDIUM",
                "ruling_year": ruling_year,
                "message": (
                    f"Binding ruling dates from {ruling_year}; confirm no 2025-2026 WCO/HTS subheading "
                    "reclassifications or CBP §1625 modifications apply."
                ),
            }
        )

    return {
        "eruling_number": eruling_num or None,
        "eruling_format_valid": eruling_format_valid,
        "eruling_verified_in_cross": cross_verified,
        "legacy_177_9_trap_triggered": bool(legacy_177_9 or revoked),
        "ruling_modified_or_revoked": revoked,
    }, findings


def _evaluate_rules_of_origin(
    roo: dict[str, Any], finished_hs_digits: str, claimed_origin: str
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(roo, dict) or not roo:
        return {"evaluated": False}, findings

    av = float(roo.get("adjusted_value_usd") or roo.get("transaction_value_usd") or 0.0)
    raw_materials = roo.get("materials") if isinstance(roo.get("materials"), list) else []
    materials = [m for m in raw_materials if isinstance(m, dict)]

    de_minimis_pct = float(roo.get("de_minimis_pct", 10.0))
    bd_thresh = float(roo.get("rvc_threshold_build_down_pct", 55.0))
    bu_thresh = float(roo.get("rvc_threshold_build_up_pct", 45.0))

    vom_calc = 0.0
    vnm_calc = 0.0
    non_orig_by_country: dict[str, float] = {}
    cth_failures: list[dict[str, Any]] = []
    ctsh_failures: list[dict[str, Any]] = []
    unchanged_non_orig_val = 0.0

    finished_h4 = finished_hs_digits[:4] if len(finished_hs_digits) >= 4 else ""
    finished_h6 = finished_hs_digits[:6] if len(finished_hs_digits) >= 6 else ""

    for mat in materials:
        val = float(mat.get("value_usd", 0.0))
        is_orig = bool(mat.get("originating", False))
        m_hs = validate_hs_code(mat.get("hs_code") or mat.get("hts_code"))["digits"]
        m_origin = str(mat.get("origin_country") or "").strip().upper()
        desc = str(mat.get("description") or m_hs or "material")

        if is_orig:
            vom_calc += val
        else:
            vnm_calc += val
            if m_origin:
                non_orig_by_country[m_origin] = non_orig_by_country.get(m_origin, 0.0) + val

            m_h4 = m_hs[:4] if len(m_hs) >= 4 else ""
            m_h6 = m_hs[:6] if len(m_hs) >= 6 else ""
            if finished_h4 and m_h4 == finished_h4:
                cth_failures.append({"description": desc, "hs_code": m_hs, "value_usd": val})
                unchanged_non_orig_val += val
            if finished_h6 and m_h6 == finished_h6:
                ctsh_failures.append({"description": desc, "hs_code": m_hs, "value_usd": val})

    vnm = float(roo.get("vnm_usd")) if roo.get("vnm_usd") is not None else round(vnm_calc, 2)
    vom = float(roo.get("vom_usd")) if roo.get("vom_usd") is not None else round(vom_calc, 2)

    if av > 0.0:
        rvc_build_down = round(((av - vnm) / av) * 100.0, 2)
        rvc_build_up = round((vom / av) * 100.0, 2)
        unchanged_pct = round((unchanged_non_orig_val / av) * 100.0, 2)
    else:
        rvc_build_down = 0.0
        rvc_build_up = 0.0
        unchanged_pct = 0.0

    cth_passed = (len(cth_failures) == 0) or (unchanged_pct <= de_minimis_pct)
    ctsh_passed = (len(ctsh_failures) == 0) or (unchanged_pct <= de_minimis_pct)
    bd_passed = rvc_build_down >= bd_thresh
    bu_passed = rvc_build_up >= bu_thresh

    if not cth_passed:
        findings.append(
            {
                "code": "ROO_CTH_TARIFF_SHIFT_FAILED",
                "severity": "HIGH",
                "unchanged_non_orig_pct": unchanged_pct,
                "de_minimis_pct": de_minimis_pct,
                "failing_materials": cth_failures,
                "message": (
                    f"CTH (4-digit heading {finished_h4}) tariff shift failed: "
                    f"{unchanged_pct:.2f}% non-originating content shares heading (exceeds {de_minimis_pct:.1f}% de minimis)."
                ),
            }
        )
    if not ctsh_passed:
        findings.append(
            {
                "code": "ROO_CTSH_TARIFF_SHIFT_FAILED",
                "severity": "MEDIUM",
                "failing_materials": ctsh_failures,
                "message": f"CTSH (6-digit subheading {finished_h6}) tariff shift failed.",
            }
        )
    if not bd_passed or not bu_passed:
        findings.append(
            {
                "code": "ROO_RVC_THRESHOLD_FAILED",
                "severity": "HIGH",
                "rvc_build_down_pct": rvc_build_down,
                "rvc_build_up_pct": rvc_build_up,
                "message": (
                    f"RVC check failed threshold(s): Build-Down={rvc_build_down:.2f}% (req {bd_thresh:.1f}%), "
                    f"Build-Up={rvc_build_up:.2f}% (req {bu_thresh:.1f}%)."
                ),
            }
        )

    # Simple-assembly / repackaging transshipment risk detection
    raw_ops = roo.get("manufacturing_operations") or payload_ops(roo)
    ops_norm = {str(op).strip().lower().replace(" ", "_") for op in raw_ops} if isinstance(raw_ops, list) else set()
    only_simple_ops = bool(ops_norm) and ops_norm.issubset(SIMPLE_ASSEMBLY_OPS)
    has_substantive_ops = bool(ops_norm & SUBSTANTIVE_MANUFACTURING_OPS)

    tariffed_non_orig_val = non_orig_by_country.get("CN", 0.0) + non_orig_by_country.get("HK", 0.0)
    tariffed_share_pct = round((tariffed_non_orig_val / av) * 100.0, 2) if av > 0 else 0.0

    transshipment_flag = False
    transshipment_reasons: list[str] = []
    if only_simple_ops:
        transshipment_flag = True
        transshipment_reasons.append("operations_limited_to_simple_assembly_or_repackaging")
    if (
        claimed_origin in TRANSSHIPMENT_WATCH_COUNTRIES
        and tariffed_share_pct >= 50.0
        and (not cth_passed or not bd_passed or not has_substantive_ops)
    ):
        transshipment_flag = True
        transshipment_reasons.append(
            f"high_cn_hk_input_share_{tariffed_share_pct:.1f}%_routed_via_{claimed_origin}"
        )

    if transshipment_flag:
        findings.append(
            {
                "code": "SIMPLE_ASSEMBLY_TRANSSHIPMENT_RISK",
                "severity": "CRITICAL",
                "reasons": transshipment_reasons,
                "cn_hk_input_share_pct": tariffed_share_pct,
                "message": (
                    "CRITICAL CBP substantial-transformation / transshipment risk: simple assembly, "
                    "repackaging, or insufficient transformation fails to confer new country of origin."
                ),
            }
        )

    return {
        "evaluated": True,
        "adjusted_value_usd": round(av, 2),
        "vom_usd": round(vom, 2),
        "vnm_usd": round(vnm, 2),
        "cth_4digit_passed": cth_passed,
        "ctsh_6digit_passed": ctsh_passed,
        "rvc_build_down_pct": rvc_build_down,
        "rvc_build_down_passed": bd_passed,
        "rvc_build_up_pct": rvc_build_up,
        "rvc_build_up_passed": bu_passed,
        "rvc_threshold_build_down_pct": bd_thresh,
        "rvc_threshold_build_up_pct": bu_thresh,
        "de_minimis_pct": de_minimis_pct,
        "unchanged_non_originating_pct": unchanged_pct,
        "transshipment_flag": transshipment_flag,
        "transshipment_reasons": transshipment_reasons,
    }, findings


def payload_ops(roo: dict[str, Any]) -> list[Any]:
    return roo.get("operations") if isinstance(roo.get("operations"), list) else []


def run(payload: dict[str, Any], upgrade_live: bool = False) -> dict[str, Any]:
    """Execute TariffGuard offline HTS-10/HS-6, 2026 tariff alert & dual-base ROO checks."""
    if not isinstance(payload, dict):
        raise ValueError("TariffGuard payload must be a JSON object")

    raw_hs = payload.get("hts_code") or payload.get("hs_code")
    hs_info = validate_hs_code(raw_hs)
    origin_country = str(payload.get("origin_country") or payload.get("claimed_origin_country") or "").strip().upper()
    findings: list[dict[str, Any]] = []

    if not hs_info["valid"]:
        findings.append(
            {
                "code": "INVALID_HTS_HS_CODE",
                "severity": "CRITICAL",
                "reasons": hs_info["reasons"],
                "message": f"HTS/HS validation failed for {raw_hs!r}: {', '.join(hs_info['reasons'])}",
            }
        )

    chapter = hs_info["chapter"]
    heading = hs_info["heading"]
    if chapter in {"98", "99"}:
        findings.append(
            {
                "code": "SPECIAL_CHAPTER_98_99_PAIRING",
                "severity": "MEDIUM",
                "chapter": chapter,
                "message": f"HTS Chapter {chapter} requires pairing with primary Chapters 1-97 classification.",
            }
        )

    alerts: list[str] = []
    if chapter in SECTION_232_CHAPTERS:
        alerts.append("SECTION_232")
        findings.append(
            {
                "code": "TARIFF_ALERT_SECTION_232",
                "severity": "HIGH",
                "chapter": chapter,
                "message": f"Section 232 alert for HS chapter {chapter}: {SECTION_232_CHAPTERS[chapter]}",
            }
        )

    if chapter in SECTION_301_CHAPTERS and origin_country in {"CN", "HK", "MO"}:
        alerts.append("SECTION_301")
        findings.append(
            {
                "code": "TARIFF_ALERT_SECTION_301",
                "severity": "HIGH",
                "chapter": chapter,
                "origin_country": origin_country,
                "message": f"Section 301 alert: origin {origin_country} + HS chapter {chapter} subject to 301 tariffs.",
            }
        )

    if heading in RECLASSIFICATION_2026_HEADINGS:
        alerts.append("RECLASSIFICATION_2026")
        findings.append(
            {
                "code": "RECLASSIFICATION_2026_SCRUTINY",
                "severity": "HIGH",
                "heading": heading,
                "message": f"2026 high-scrutiny heading {heading}: {RECLASSIFICATION_2026_HEADINGS[heading]}",
            }
        )

    ruling_summary, ruling_findings = _evaluate_rulings(payload)
    findings.extend(ruling_findings)

    roo_input = payload.get("rules_of_origin") if isinstance(payload.get("rules_of_origin"), dict) else {}
    roo_summary, roo_findings = _evaluate_rules_of_origin(roo_input, hs_info["digits"], origin_country)
    findings.extend(roo_findings)

    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    has_high = any(f["severity"] == "HIGH" for f in findings)
    has_medium = any(f["severity"] == "MEDIUM" for f in findings)
    status = "BLOCKED" if has_critical else ("HIGH_SCRUTINY_REVIEW" if has_high else ("REVIEW_REQUIRED" if has_medium else "PASS"))

    summary: dict[str, Any] = {
        "status": status,
        "origin_country": origin_country or None,
        "hs_validation": hs_info,
        "active_tariff_alerts": alerts,
        "ruling_compliance": ruling_summary,
        "rules_of_origin": roo_summary,
    }

    return wrap_result(
        tool=TOOL_NAME,
        slug=SLUG,
        incumbent=INCUMBENT,
        inputs=payload,
        summary=summary,
        findings=findings,
        upgrade_live=upgrade_live,
    )
