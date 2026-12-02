"""DutySlice — Offline post-2026 landed cost, tariff stack, EU VAT, and Form 5106 compliance verifier."""

from __future__ import annotations

import re
from typing import Any

from .._common import wrap_result

SLUG = "dutyslice"
TOOL_NAME = "DutySlice"
INCUMBENT = "Zonos"
INCUMBENT_PRICING_URL = "https://zonos.com/pricing"

# All 27 EU member states standard VAT rates (%)
EU_VAT_RATES: dict[str, float] = {
    "AT": 20.0,
    "BE": 21.0,
    "BG": 20.0,
    "CY": 19.0,
    "CZ": 21.0,
    "DE": 19.0,
    "DK": 25.0,
    "EE": 24.0,
    "ES": 21.0,
    "FI": 25.5,
    "FR": 20.0,
    "GR": 24.0,
    "HR": 25.0,
    "HU": 27.0,
    "IE": 23.0,
    "IT": 22.0,
    "LT": 21.0,
    "LU": 17.0,
    "LV": 21.0,
    "MT": 18.0,
    "NL": 21.0,
    "PL": 23.0,
    "PT": 23.0,
    "RO": 21.0,
    "SE": 25.0,
    "SI": 22.0,
    "SK": 23.0,
}

EU_COUNTRY_ALIASES: dict[str, str] = {
    "EL": "GR",
}

# Illustrative US baseline MFN duty rates (%) by 2-digit HS chapter (overridable per line item)
US_MFN_CHAPTER_RATES: dict[str, float] = {
    "28": 5.5,
    "29": 6.5,
    "30": 0.0,
    "38": 5.0,
    "39": 5.3,
    "40": 2.5,
    "42": 12.0,
    "44": 3.2,
    "48": 0.0,
    "49": 0.0,
    "61": 16.5,
    "62": 16.0,
    "63": 9.0,
    "64": 12.5,
    "65": 7.5,
    "69": 8.0,
    "70": 6.0,
    "71": 5.5,
    "72": 0.0,
    "73": 2.9,
    "74": 3.0,
    "76": 3.0,
    "82": 5.3,
    "83": 3.9,
    "84": 2.0,
    "85": 2.5,
    "87": 2.5,
    "88": 0.0,
    "90": 1.7,
    "91": 5.1,
    "94": 0.0,
    "95": 0.0,
    "96": 4.5,
}

# US Section 301 rates (%) for CN/HK origins by 4-digit heading / 2-digit chapter
US_SECTION_301_HEADING_RATES: dict[str, float] = {
    "8507": 25.0,   # Lithium-ion batteries / EV battery packs (25% / 2026 higher tiers overridable)
    "8541": 50.0,   # Solar cells & modules
    "8542": 50.0,   # Semiconductors
    "8703": 100.0,  # Electric vehicles
    "6307": 25.0,   # Facemasks / medical textiles
    "9018": 25.0,   # Medical instruments / syringes
}

US_SECTION_301_CHAPTER_RATES: dict[str, float] = {
    "28": 25.0,
    "29": 25.0,
    "38": 25.0,
    "39": 25.0,
    "40": 25.0,
    "42": 25.0,
    "44": 25.0,
    "48": 25.0,
    "61": 7.5,
    "62": 7.5,
    "63": 7.5,
    "64": 7.5,
    "69": 25.0,
    "70": 25.0,
    "72": 25.0,
    "73": 25.0,
    "76": 25.0,
    "82": 25.0,
    "83": 25.0,
    "84": 25.0,
    "85": 25.0,
    "87": 25.0,
    "90": 25.0,
    "94": 25.0,
    "95": 7.5,
}

# US 2026 baseline Reciprocal Tariff schedule (%) by origin (overridable per line)
US_RECIPROCAL_ORIGIN_RATES: dict[str, float] = {
    "US": 0.0,
    "CN": 34.0,
    "HK": 34.0,
    "MO": 34.0,
    "VN": 20.0,
    "IN": 25.0,
    "TW": 20.0,
    "KR": 15.0,
    "JP": 15.0,
    "TH": 19.0,
    "MY": 19.0,
    "ID": 19.0,
    "CH": 15.0,
    "GB": 10.0,
    "AU": 10.0,
    "SG": 10.0,
}

# US IEEPA baseline rates (%) by origin (overridable per line)
US_IEEPA_ORIGIN_RATES: dict[str, float] = {
    "CN": 20.0,
    "HK": 20.0,
    "CA": 25.0,
    "MX": 25.0,
}

# US MPF and HMF statutory parameters
US_MPF_RATE = 0.003464  # 0.3464%
US_MPF_FORMAL_MIN_USD = 32.71
US_MPF_FORMAL_MAX_USD = 634.62
US_MPF_INFORMAL_REF_USD = 2.62
US_HMF_RATE = 0.00125   # 0.125% ocean shipments

# EU 2026 low-value customs reform parameters
EU_LOW_VALUE_THRESHOLD_EUR = 150.0
EU_FLAT_DUTY_PER_HS_LINE_EUR = 3.0
DEFAULT_EUR_PER_USD = 0.92

# EU CCT baseline MFN duty rates (%) when consignment >= EUR 150 (overridable per line)
EU_CHAPTER_DUTY_RATES: dict[str, float] = {
    "39": 6.5,
    "42": 9.7,
    "61": 12.0,
    "62": 12.0,
    "64": 16.9,
    "73": 2.7,
    "84": 1.7,
    "85": 2.5,
    "87": 10.0,
    "90": 0.0,
    "94": 0.0,
    "95": 4.7,
}

_PO_BOX_RE = re.compile(
    r"(?:\bp\.?\s*o\.?\s*box\b|\bpost\s+office\s+box\b|\bpmb\b|\bapo\b|\bfpo\b|\bdpo\b|\bbox\s*#?\s*\d+)",
    re.IGNORECASE,
)
_BROKER_OR_VIRTUAL_RE = re.compile(
    r"(?:\bc\s*/\s*o\b|\bcare\s+of\b|\bcustoms\s+broker\b|\bfreight\s+forwarder\b|"
    r"\bvirtual\s+office\b|\bups\s+store\b|\bregus\b|\banytime\s+mailbox\b|\bipostal\b|\bcmra\b)",
    re.IGNORECASE,
)


def _normalize_country(code: Any) -> str:
    raw = str(code or "").strip().upper()
    return EU_COUNTRY_ALIASES.get(raw, raw)


def _normalize_hs(code: Any) -> str:
    digits = re.sub(r"[^0-9]", "", str(code or ""))
    return digits


def _to_float(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    return float(val)


def _check_form_5106(importer: Any, entry_type: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate CBP Form 5106 physical street address requirement (reject PO Box & broker substitution)."""
    findings: list[dict[str, Any]] = []
    if not isinstance(importer, dict) or not importer:
        severity = "CRITICAL" if entry_type == "formal" else "HIGH"
        findings.append(
            {
                "code": "FORM_5106_MISSING",
                "severity": severity,
                "message": (
                    "CBP Form 5106 importer physical-address block is missing. "
                    "Post-2026 US entries require verified physical street address of Importer of Record."
                ),
            }
        )
        return {"compliant": False, "status": "MISSING", "reasons": ["missing_importer_block"]}, findings

    address_type = str(importer.get("address_type", "")).strip().lower()
    is_broker = bool(importer.get("is_broker_address", False) or importer.get("c_o_broker", False))
    street = str(importer.get("street") or importer.get("address") or importer.get("physical_address") or "").strip()
    street2 = str(importer.get("street2") or importer.get("address_line2") or "").strip()
    city = str(importer.get("city", "")).strip()
    postal = str(importer.get("postal_code") or importer.get("zip") or "").strip()
    combined = " ".join(part for part in (street, street2, str(importer.get("name", ""))) if part)

    reasons: list[str] = []
    if is_broker or address_type in {"broker", "customs_broker", "freight_forwarder"}:
        reasons.append("broker_address_substitution_prohibited")
    if address_type in {"po_box", "pobox", "virtual", "cmra"}:
        reasons.append(f"prohibited_address_type:{address_type}")
    if _PO_BOX_RE.search(combined):
        reasons.append("po_box_or_military_box_rejected")
    if _BROKER_OR_VIRTUAL_RE.search(combined):
        reasons.append("broker_care_of_or_virtual_mailbox_rejected")
    if not street:
        reasons.append("missing_physical_street_address")
    if not city:
        reasons.append("missing_city")
    if not postal:
        reasons.append("missing_postal_code")

    if reasons:
        findings.append(
            {
                "code": "FORM_5106_NON_COMPLIANT",
                "severity": "CRITICAL",
                "reasons": reasons,
                "message": (
                    "CBP Form 5106 physical-address compliance FAILED: PO Boxes, virtual mailboxes, "
                    "and customs broker/freight forwarder c/o addresses are prohibited for IOR physical location."
                ),
            }
        )
        return {"compliant": False, "status": "REJECTED", "reasons": reasons}, findings

    findings.append(
        {
            "code": "FORM_5106_VERIFIED",
            "severity": "INFO",
            "message": "CBP Form 5106 physical street address checks passed.",
        }
    )
    return {"compliant": True, "status": "PASS", "reasons": []}, findings


def _evaluate_us_import(payload: dict[str, Any], items: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    transport_mode = str(payload.get("transport_mode", "air")).strip().lower()
    is_ocean = transport_mode in {"ocean", "sea", "vessel", "maritime"}

    if payload.get("claim_de_minimis"):
        findings.append(
            {
                "code": "US_DE_MINIMIS_SUSPENDED",
                "severity": "CRITICAL",
                "message": (
                    "US de minimis duty-free exemption is suspended post-2026. "
                    "Shipments cannot clear duty-free under $800 de minimis; full entry & duties apply."
                ),
            }
        )

    line_results: list[dict[str, Any]] = []
    total_value_usd = 0.0
    total_mfn_usd = 0.0
    total_301_usd = 0.0
    total_reciprocal_usd = 0.0
    total_ieepa_usd = 0.0
    all_usmca = bool(items)

    for idx, item in enumerate(items, start=1):
        hs = _normalize_hs(item.get("hs_code") or item.get("hts_code"))
        chapter = hs[:2] if len(hs) >= 2 else ""
        heading = hs[:4] if len(hs) >= 4 else ""
        origin = _normalize_country(item.get("origin_country") or payload.get("origin_country") or "CN")
        usmca_origin = bool(item.get("usmca_origin", payload.get("usmca_origin", False))) and origin in {"CA", "MX"}
        if not usmca_origin:
            all_usmca = False

        qty = _to_float(item.get("quantity"), 1.0)
        if item.get("customs_value_usd") is not None:
            val_usd = _to_float(item.get("customs_value_usd"))
        elif item.get("value_usd") is not None:
            val_usd = _to_float(item.get("value_usd"))
        else:
            val_usd = _to_float(item.get("unit_price_usd")) * qty

        if item.get("mfn_rate_pct") is not None:
            mfn_rate = _to_float(item.get("mfn_rate_pct"))
        elif usmca_origin:
            mfn_rate = 0.0
        else:
            mfn_rate = US_MFN_CHAPTER_RATES.get(chapter, 4.5)

        if item.get("section_301_rate_pct") is not None:
            s301_rate = _to_float(item.get("section_301_rate_pct"))
        elif origin in {"CN", "HK"}:
            s301_rate = US_SECTION_301_HEADING_RATES.get(
                heading, US_SECTION_301_CHAPTER_RATES.get(chapter, 0.0)
            )
        else:
            s301_rate = 0.0

        if item.get("reciprocal_rate_pct") is not None:
            recip_rate = _to_float(item.get("reciprocal_rate_pct"))
        elif origin == "US" or usmca_origin:
            recip_rate = 0.0
        elif origin in EU_VAT_RATES:
            recip_rate = 15.0
        else:
            recip_rate = US_RECIPROCAL_ORIGIN_RATES.get(origin, 10.0)

        if item.get("ieepa_rate_pct") is not None:
            ieepa_rate = _to_float(item.get("ieepa_rate_pct"))
        elif usmca_origin:
            ieepa_rate = 0.0
        else:
            ieepa_rate = US_IEEPA_ORIGIN_RATES.get(origin, 0.0)

        mfn_duty = round(val_usd * (mfn_rate / 100.0), 2)
        s301_duty = round(val_usd * (s301_rate / 100.0), 2)
        recip_duty = round(val_usd * (recip_rate / 100.0), 2)
        ieepa_duty = round(val_usd * (ieepa_rate / 100.0), 2)
        line_duty = round(mfn_duty + s301_duty + recip_duty + ieepa_duty, 2)

        total_value_usd += val_usd
        total_mfn_usd += mfn_duty
        total_301_usd += s301_duty
        total_reciprocal_usd += recip_duty
        total_ieepa_usd += ieepa_duty

        line_results.append(
            {
                "line_number": idx,
                "sku": str(item.get("sku") or f"LINE-{idx}"),
                "hs_code": hs or "UNSPECIFIED",
                "origin_country": origin,
                "usmca_origin": usmca_origin,
                "customs_value_usd": round(val_usd, 2),
                "rates_pct": {
                    "mfn": mfn_rate,
                    "section_301": s301_rate,
                    "reciprocal": recip_rate,
                    "ieepa": ieepa_rate,
                    "effective_total": round(mfn_rate + s301_rate + recip_rate + ieepa_rate, 2),
                },
                "duties_usd": {
                    "mfn": mfn_duty,
                    "section_301": s301_duty,
                    "reciprocal": recip_duty,
                    "ieepa": ieepa_duty,
                    "total": line_duty,
                },
            }
        )

    total_value_usd = round(total_value_usd, 2)
    freight_usd = round(_to_float(payload.get("freight_usd"), 0.0), 2)
    insurance_usd = round(_to_float(payload.get("insurance_usd"), 0.0), 2)

    raw_entry_type = str(payload.get("entry_type", "")).strip().lower()
    if raw_entry_type in {"formal", "informal"}:
        entry_type = raw_entry_type
    else:
        entry_type = "formal" if total_value_usd > 2500.0 else "informal"

    mpf_raw = round(total_value_usd * US_MPF_RATE, 2)
    mpf_formal_clamped = round(min(US_MPF_FORMAL_MAX_USD, max(US_MPF_FORMAL_MIN_USD, mpf_raw)), 2)

    mpf_exempt = bool(payload.get("mpf_exempt", False) or (all_usmca and items))
    if mpf_exempt:
        mpf_usd = 0.0
    elif entry_type == "formal":
        mpf_usd = mpf_formal_clamped
    else:
        mpf_usd = US_MPF_INFORMAL_REF_USD

    hmf_usd = round(total_value_usd * US_HMF_RATE, 2) if is_ocean else 0.0

    form_5106_block = payload.get("importer_of_record") or payload.get("form_5106")
    f5106_status, f5106_findings = _check_form_5106(form_5106_block, entry_type)
    findings.extend(f5106_findings)

    total_duties_usd = round(total_mfn_usd + total_301_usd + total_reciprocal_usd + total_ieepa_usd, 2)
    total_fees_usd = round(mpf_usd + hmf_usd, 2)
    total_landed_cost_usd = round(total_value_usd + freight_usd + insurance_usd + total_duties_usd + total_fees_usd, 2)

    findings.append(
        {
            "code": "US_TARIFF_STACK_COMPUTED",
            "severity": "INFO",
            "entry_type": entry_type,
            "message": (
                f"Computed post-2026 US {entry_type} entry duties (${total_duties_usd:.2f}) + "
                f"MPF (${mpf_usd:.2f}) + HMF (${hmf_usd:.2f})."
            ),
        }
    )

    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    has_high = any(f["severity"] == "HIGH" for f in findings)
    status = "NON_COMPLIANT" if has_critical else ("REVIEW_REQUIRED" if has_high else "COMPLIANT")

    summary: dict[str, Any] = {
        "regime": "US_POST_2026_SUSPENDED_DE_MINIMIS",
        "destination_country": "US",
        "de_minimis_policy": "SUSPENDED ($0 exemption; post-2026 entry required)",
        "entry_type": entry_type,
        "transport_mode": transport_mode,
        "compliance_status": status,
        "currency": "USD",
        "customs_value_usd": total_value_usd,
        "freight_usd": freight_usd,
        "insurance_usd": insurance_usd,
        "duty_breakdown_usd": {
            "mfn": round(total_mfn_usd, 2),
            "section_301": round(total_301_usd, 2),
            "reciprocal": round(total_reciprocal_usd, 2),
            "ieepa": round(total_ieepa_usd, 2),
            "total_duties": total_duties_usd,
        },
        "fees_usd": {
            "mpf_applied": mpf_usd,
            "mpf_rate_pct": round(US_MPF_RATE * 100, 4),
            "mpf_raw_calc": mpf_raw,
            "mpf_formal_clamped": mpf_formal_clamped,
            "mpf_formal_min": US_MPF_FORMAL_MIN_USD,
            "mpf_formal_max": US_MPF_FORMAL_MAX_USD,
            "mpf_informal_ref": US_MPF_INFORMAL_REF_USD,
            "mpf_exempt": mpf_exempt,
            "hmf_applied": hmf_usd,
            "hmf_rate_pct": round(US_HMF_RATE * 100, 3),
            "total_fees": total_fees_usd,
        },
        "total_landed_cost_usd": total_landed_cost_usd,
        "form_5106": f5106_status,
        "line_items": line_results,
    }
    return summary, findings


def _evaluate_eu_import(
    payload: dict[str, Any], items: list[dict[str, Any]], dest_country: str
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    vat_rate_pct = _to_float(payload.get("vat_rate_override_pct"), EU_VAT_RATES[dest_country])
    eur_per_usd = _to_float(payload.get("eur_per_usd"), DEFAULT_EUR_PER_USD)

    line_results: list[dict[str, Any]] = []
    total_value_eur = 0.0
    distinct_hs: set[str] = set()

    for idx, item in enumerate(items, start=1):
        hs = _normalize_hs(item.get("hs_code") or item.get("hts_code"))
        distinct_hs.add(hs[:6] if len(hs) >= 6 else (hs or f"UNSPECIFIED-{idx}"))
        qty = _to_float(item.get("quantity"), 1.0)
        if item.get("customs_value_eur") is not None:
            val_eur = _to_float(item.get("customs_value_eur"))
        elif item.get("value_eur") is not None:
            val_eur = _to_float(item.get("value_eur"))
        elif item.get("customs_value_usd") is not None:
            val_eur = _to_float(item.get("customs_value_usd")) * eur_per_usd
        elif item.get("value_usd") is not None:
            val_eur = _to_float(item.get("value_usd")) * eur_per_usd
        else:
            val_eur = _to_float(item.get("unit_price_eur"), _to_float(item.get("unit_price_usd")) * eur_per_usd) * qty

        total_value_eur += val_eur
        line_results.append(
            {
                "line_number": idx,
                "sku": str(item.get("sku") or f"LINE-{idx}"),
                "hs_code": hs or "UNSPECIFIED",
                "chapter": hs[:2] if len(hs) >= 2 else "",
                "customs_value_eur": round(val_eur, 2),
                "eu_duty_rate_override_pct": item.get("eu_duty_rate_pct"),
            }
        )

    total_value_eur = round(total_value_eur, 2)
    freight_eur = round(
        _to_float(payload.get("freight_eur"), _to_float(payload.get("freight_usd"), 0.0) * eur_per_usd), 2
    )
    insurance_eur = round(
        _to_float(payload.get("insurance_eur"), _to_float(payload.get("insurance_usd"), 0.0) * eur_per_usd), 2
    )

    distinct_hs_count = len(distinct_hs)
    low_value_regime = total_value_eur < EU_LOW_VALUE_THRESHOLD_EUR

    if low_value_regime:
        customs_duty_eur = round(distinct_hs_count * EU_FLAT_DUTY_PER_HS_LINE_EUR, 2)
        for line in line_results:
            line["duty_model"] = "EU_EUR_3_PER_HS_LINE"
        findings.append(
            {
                "code": "EU_LOW_VALUE_EUR_3_PER_HS_LINE",
                "severity": "INFO",
                "distinct_hs_lines": distinct_hs_count,
                "flat_duty_eur": customs_duty_eur,
                "message": (
                    f"EU consignment intrinsic value EUR {total_value_eur:.2f} < EUR 150: "
                    f"EUR 3.00 flat duty per distinct HS line applied across {distinct_hs_count} line(s) = EUR {customs_duty_eur:.2f}."
                ),
            }
        )
    else:
        customs_duty_eur = 0.0
        for line in line_results:
            override = line.pop("eu_duty_rate_override_pct")
            rate = _to_float(override) if override is not None else EU_CHAPTER_DUTY_RATES.get(line["chapter"], 4.0)
            line_duty = round(line["customs_value_eur"] * (rate / 100.0), 2)
            line["duty_model"] = "EU_CCT_AD_VALOREM"
            line["eu_duty_rate_pct"] = rate
            line["duty_eur"] = line_duty
            customs_duty_eur += line_duty
        customs_duty_eur = round(customs_duty_eur, 2)
        findings.append(
            {
                "code": "EU_AD_VALOREM_CUSTOMS_DUTY",
                "severity": "INFO",
                "message": (
                    f"EU consignment intrinsic value EUR {total_value_eur:.2f} >= EUR 150: "
                    f"standard EU ad-valorem CCT customs duty applies (EUR {customs_duty_eur:.2f})."
                ),
            }
        )

    if payload.get("claim_de_minimis"):
        findings.append(
            {
                "code": "EU_150_EXEMPTION_REMOVED",
                "severity": "CRITICAL",
                "message": "EU EUR 150 customs duty exemption is abolished; EUR 3/HS-line interim duty applies.",
            }
        )

    vat_taxable_base_eur = round(total_value_eur + freight_eur + insurance_eur + customs_duty_eur, 2)
    import_vat_eur = round(vat_taxable_base_eur * (vat_rate_pct / 100.0), 2)
    total_landed_cost_eur = round(vat_taxable_base_eur + import_vat_eur, 2)

    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    summary: dict[str, Any] = {
        "regime": "EU_2026_CUSTOMS_REFORM",
        "destination_country": dest_country,
        "eu_member_state_count": len(EU_VAT_RATES),
        "compliance_status": "NON_COMPLIANT" if has_critical else "COMPLIANT",
        "currency": "EUR",
        "eur_per_usd": eur_per_usd,
        "intrinsic_value_eur": total_value_eur,
        "low_value_under_150_eur": low_value_regime,
        "distinct_hs_lines": distinct_hs_count,
        "eur_3_per_hs_line_applied": low_value_regime,
        "customs_duty_eur": customs_duty_eur,
        "freight_eur": freight_eur,
        "insurance_eur": insurance_eur,
        "vat_rate_pct": vat_rate_pct,
        "vat_taxable_base_eur": vat_taxable_base_eur,
        "import_vat_eur": import_vat_eur,
        "total_landed_cost_eur": total_landed_cost_eur,
        "line_items": line_results,
    }
    return summary, findings


def run(payload: dict[str, Any], upgrade_live: bool = False) -> dict[str, Any]:
    """Execute DutySlice offline landed-cost and post-2026 compliance evaluation."""
    if not isinstance(payload, dict):
        raise ValueError("DutySlice payload must be a JSON object")

    dest = _normalize_country(payload.get("destination_country") or "US")
    raw_items = payload.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("DutySlice payload requires a non-empty 'items' list")
    items = [item for item in raw_items if isinstance(item, dict)]
    if not items:
        raise ValueError("DutySlice 'items' must contain JSON objects")

    if dest == "US":
        summary, findings = _evaluate_us_import(payload, items)
    elif dest in EU_VAT_RATES:
        summary, findings = _evaluate_eu_import(payload, items, dest)
    else:
        total_val = sum(
            _to_float(i.get("customs_value_usd", i.get("value_usd", 0.0))) for i in items
        )
        duty_rate = _to_float(payload.get("duty_rate_pct"), 5.0)
        vat_rate = _to_float(payload.get("vat_rate_pct"), 0.0)
        duty_amt = round(total_val * (duty_rate / 100.0), 2)
        vat_amt = round((total_val + duty_amt) * (vat_rate / 100.0), 2)
        findings = [
            {
                "code": "REST_OF_WORLD_FALLBACK",
                "severity": "INFO",
                "message": (
                    f"Destination {dest} is outside US/EU27 built-in 2026 schedules; "
                    "calculated using explicit/fallback rates."
                ),
            }
        ]
        summary = {
            "regime": "GENERIC_LANDED_COST",
            "destination_country": dest,
            "compliance_status": "REVIEW_REQUIRED",
            "currency": "USD",
            "customs_value_usd": round(total_val, 2),
            "customs_duty_usd": duty_amt,
            "import_tax_usd": vat_amt,
            "total_landed_cost_usd": round(total_val + duty_amt + vat_amt, 2),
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
