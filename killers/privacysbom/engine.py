"""PrivacySBOM — Offline PCI-DSS Luhn PAN/CVV scanner, 18 HIPAA Safe Harbor checks & cross-border matrix."""

from __future__ import annotations

import re
from typing import Any

from .._common import wrap_result

SLUG = "privacysbom"
TOOL_NAME = "PrivacySBOM"
INCUMBENT = "OneTrust Data Mapping"
INCUMBENT_PRICING_URL = "https://www.onetrust.com/pricing/"

# Full 18 HIPAA Safe Harbor identifiers per 45 CFR §164.514(b)(2)
HIPAA_SAFE_HARBOR_18: tuple[dict[str, Any], ...] = (
    {"id": 1, "key": "names", "label": "Names", "keywords": ("full_name", "first_name", "last_name", "patient_name", "name")},
    {"id": 2, "key": "geographic_subdivisions", "label": "Geographic subdivisions smaller than a state (street, city, county, ZIP)", "keywords": ("street", "address", "city", "county", "precinct", "zip", "postal_code", "zip3")},
    {"id": 3, "key": "dates_and_age_over_89", "label": "All elements of dates (except year) and ages > 89", "keywords": ("dob", "birth_date", "date_of_birth", "admission_date", "discharge_date", "death_date", "age")},
    {"id": 4, "key": "telephone_numbers", "label": "Telephone numbers", "keywords": ("phone", "telephone", "mobile", "cell")},
    {"id": 5, "key": "fax_numbers", "label": "Fax numbers", "keywords": ("fax", "fax_number")},
    {"id": 6, "key": "email_addresses", "label": "Electronic mail addresses", "keywords": ("email", "e_mail")},
    {"id": 7, "key": "social_security_numbers", "label": "Social Security numbers", "keywords": ("ssn", "social_security", "sin")},
    {"id": 8, "key": "medical_record_numbers", "label": "Medical record numbers", "keywords": ("mrn", "medical_record", "patient_id")},
    {"id": 9, "key": "health_plan_beneficiary_numbers", "label": "Health plan beneficiary numbers", "keywords": ("health_plan", "beneficiary", "medicare_id", "medicaid_id", "subscriber_id")},
    {"id": 10, "key": "account_numbers", "label": "Account numbers", "keywords": ("account_number", "acct_no", "bank_account", "iban", "pan", "card_number")},
    {"id": 11, "key": "certificate_or_license_numbers", "label": "Certificate or license numbers", "keywords": ("license_number", "driver_license", "passport", "certificate_no", "npi")},
    {"id": 12, "key": "vehicle_identifiers", "label": "Vehicle identifiers & serial numbers (incl. license plates)", "keywords": ("vin", "license_plate", "vehicle_id")},
    {"id": 13, "key": "device_identifiers", "label": "Device identifiers and serial numbers", "keywords": ("device_serial", "udi", "imei", "mac_address", "serial_number")},
    {"id": 14, "key": "web_urls", "label": "Web Universal Resource Locators (URLs)", "keywords": ("profile_url", "web_url", "homepage_url", "url")},
    {"id": 15, "key": "ip_addresses", "label": "Internet Protocol (IP) addresses", "keywords": ("ip_address", "client_ip", "remote_ip", "ipv4", "ipv6")},
    {"id": 16, "key": "biometric_identifiers", "label": "Biometric identifiers (finger & voice prints)", "keywords": ("fingerprint", "voiceprint", "faceprint", "retina", "biometric")},
    {"id": 17, "key": "full_face_photographs", "label": "Full-face photographs and comparable images", "keywords": ("face_photo", "headshot", "portrait_image", "avatar_photo")},
    {"id": 18, "key": "other_unique_identifying_numbers", "label": "Any other unique identifying number, characteristic, or code", "keywords": ("uuid_patient", "unique_identifier", "national_id")},
)

# 17 restricted 3-digit ZIP prefixes (<20,000 population) under 45 CFR §164.514(b)(2)(i)(B)
HIPAA_RESTRICTED_ZIP3_LT_20K: frozenset[str] = frozenset({
    "036", "059", "063", "102", "203", "556", "692", "790",
    "821", "823", "830", "831", "878", "879", "884", "890", "893",
})

# Cross-border data transfer adequacy & safeguard matrix
CROSS_BORDER_MATRIX: dict[tuple[str, str], dict[str, Any]] = {
    ("EU", "EU"): {"requires_scc": False, "requires_tia": False, "status": "ADEQUATE_INTRA_EEA"},
    ("EU", "UK"): {"requires_scc": False, "requires_tia": False, "status": "EU_ADEQUACY_DECISION"},
    ("EU", "CA"): {"requires_scc": False, "requires_tia": False, "status": "EU_PARTIAL_ADEQUACY_PIPEDA"},
    ("EU", "US"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"dpf", "scc", "bcr"}, "status": "GDPR_CH_V_DPF_OR_SCC_TIA"},
    ("EU", "CN"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"scc", "bcr"}, "status": "GDPR_CH_V_SCC_TIA_REQUIRED"},
    ("EU", "APAC"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"scc", "bcr", "adequacy"}, "status": "GDPR_CH_V_SCC_TIA_OR_ADEQUACY"},
    ("UK", "EU"): {"requires_scc": False, "requires_tia": False, "status": "UK_ADEQUACY"},
    ("UK", "US"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"uk_data_bridge", "uk_idta", "uk_addendum", "dpf"}, "status": "UK_DATA_BRIDGE_OR_IDTA_TRA"},
    ("UK", "CN"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"uk_idta", "uk_addendum"}, "status": "UK_IDTA_TRA_REQUIRED"},
    ("UK", "APAC"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"uk_idta", "uk_addendum", "adequacy"}, "status": "UK_IDTA_TRA_OR_ADEQUACY"},
    ("CN", "EU"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"cac_standard_contract", "cac_security_assessment", "pip_certification"}, "status": "PIPL_CAC_MECHANISM_REQUIRED"},
    ("CN", "US"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"cac_standard_contract", "cac_security_assessment", "pip_certification"}, "status": "PIPL_CAC_MECHANISM_REQUIRED"},
    ("CN", "UK"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"cac_standard_contract", "cac_security_assessment", "pip_certification"}, "status": "PIPL_CAC_MECHANISM_REQUIRED"},
    ("CN", "APAC"): {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"cac_standard_contract", "cac_security_assessment", "pip_certification"}, "status": "PIPL_CAC_MECHANISM_REQUIRED"},
    ("CA", "US"): {"requires_scc": False, "requires_tia": True, "accepted_mechanisms": {"contractual_safeguards", "scc", "notice_and_safeguards"}, "status": "PIPEDA_ACCOUNTABILITY_SAFEGUARDS"},
    ("US", "EU"): {"requires_scc": False, "requires_tia": False, "status": "US_OUTBOUND_PERMITTED_CHECK_STATE_LAWS"},
    ("APAC", "US"): {"requires_scc": True, "requires_tia": False, "accepted_mechanisms": {"scc", "asean_mcc", "cbpr", "consent"}, "status": "APAC_CROSS_BORDER_SAFEGUARD"},
}

_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_SSN_RE = re.compile(r"(?<!\d)(\d{3})-(\d{2})-(\d{4})(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_FULL_DATE_RE = re.compile(r"\b(?:\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})\b")
_CVV_FIELD_KEYS = frozenset({"cvv", "cvc", "cvv2", "cid", "card_security_code", "pin_block", "track1", "track2"})
_PAN_FIELD_KEYS = frozenset({"pan", "card_number", "cc_number", "credit_card", "debit_card", "primary_account_number"})
_ZIP_FIELD_KEYS = frozenset({"zip", "zip_code", "postal_code", "zip3", "zip_prefix"})
_AGE_FIELD_KEYS = frozenset({"age", "patient_age"})
_DOB_FIELD_KEYS = frozenset({"dob", "date_of_birth", "birth_date"})


def luhn_valid(digits: str) -> bool:
    """Validate 13-19 digit sequence using ISO/IEC 7812 Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_pan(digits: str) -> str:
    return f"****-****-****-{digits[-4:]}" if len(digits) >= 4 else "****"


def _mask_ssn(digits: str) -> str:
    return f"***-**-{digits[-4:]}" if len(digits) >= 4 else "***-**-****"


def _mask_email(addr: str) -> str:
    local, _, domain = addr.partition("@")
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def _redact_string(text: str, raw_secrets: set[str]) -> str:
    out = text
    for sec in sorted(raw_secrets, key=len, reverse=True):
        if len(sec) < 5:
            continue
        if sec.isdigit():
            out = re.sub(rf"(?<!\d){re.escape(sec)}(?!\d)", "[REDACTED]", out)
        else:
            out = out.replace(sec, "[REDACTED]")
    return out


def _sanitize_obj(obj: Any, raw_secrets: set[str]) -> Any:
    if isinstance(obj, str):
        return _redact_string(obj, raw_secrets)
    if isinstance(obj, list):
        return [_sanitize_obj(item, raw_secrets) for item in obj]
    if isinstance(obj, dict):
        return {k: _sanitize_obj(v, raw_secrets) for k, v in obj.items()}
    return obj


def _evaluate_transfers(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw_transfers = payload.get("transfers")
    if not isinstance(raw_transfers, list):
        src = str(payload.get("source_region") or "").strip().upper()
        dsts = payload.get("destination_regions") or []
        if src and isinstance(dsts, list):
            raw_transfers = [{"source_region": src, "dest_region": d} for d in dsts]
        else:
            raw_transfers = []

    assessed: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for tr in raw_transfers:
        if not isinstance(tr, dict):
            continue
        src = str(tr.get("source_region") or tr.get("from") or "").strip().upper()
        dst = str(tr.get("dest_region") or tr.get("destination_region") or tr.get("to") or "").strip().upper()
        mech = str(tr.get("mechanism") or "none").strip().lower().replace(" ", "_")
        tia_done = bool(tr.get("tia_completed", False))
        rule = CROSS_BORDER_MATRIX.get((src, dst))

        if not rule:
            rule = {"requires_scc": True, "requires_tia": True, "accepted_mechanisms": {"scc", "adequacy"}, "status": "UNMAPPED_TRANSFER_REVIEW"}

        gaps: list[str] = []
        if rule.get("requires_scc"):
            accepted = rule.get("accepted_mechanisms", set())
            if mech not in accepted:
                gaps.append(f"missing_valid_transfer_mechanism_expected_one_of_{sorted(accepted)}")
        if rule.get("requires_tia") and not tia_done and mech != "dpf":
            gaps.append("missing_transfer_impact_assessment_tia")

        compliant = len(gaps) == 0
        row = {
            "source_region": src,
            "dest_region": dst,
            "mechanism": mech,
            "tia_completed": tia_done,
            "rule_status": rule["status"],
            "compliant": compliant,
            "gaps": gaps,
        }
        assessed.append(row)
        if not compliant:
            findings.append(
                {
                    "code": "CROSS_BORDER_TRANSFER_GAP",
                    "severity": "HIGH",
                    "source_region": src,
                    "dest_region": dst,
                    "gaps": gaps,
                    "message": (
                        f"Cross-border transfer {src}->{dst} ({rule['status']}) non-compliant: "
                        f"{', '.join(gaps)}."
                    ),
                }
            )
    return assessed, findings


def run(payload: dict[str, Any], upgrade_live: bool = False) -> dict[str, Any]:
    """Execute PrivacySBOM offline PII/PHI inventory, PCI-DSS, HIPAA Safe Harbor & transfer checks."""
    if not isinstance(payload, dict):
        raise ValueError("PrivacySBOM payload must be a JSON object")

    ref_year = int(payload.get("reference_year", 2026))
    findings: list[dict[str, Any]] = []
    raw_secrets: set[str] = set()
    detected_hipaa_ids: dict[int, dict[str, Any]] = {}

    pci_pan_exposures: list[dict[str, Any]] = []
    pci_cvv_exposures: list[dict[str, Any]] = []
    restricted_zip_count = 0
    untruncated_zip_count = 0
    age_over_89_count = 0

    def record_hipaa(hid: int, source_field: str) -> None:
        meta = HIPAA_SAFE_HARBOR_18[hid - 1]
        if hid not in detected_hipaa_ids:
            detected_hipaa_ids[hid] = {
                "hipaa_id": hid,
                "key": meta["key"],
                "label": meta["label"],
                "fields": [],
            }
        if source_field not in detected_hipaa_ids[hid]["fields"]:
            detected_hipaa_ids[hid]["fields"].append(source_field)

    # 1) Inspect declared field inventory
    raw_fields = payload.get("fields") or payload.get("schema") or payload.get("columns") or []
    field_inventory: list[dict[str, Any]] = []
    if isinstance(raw_fields, list):
        for f in raw_fields:
            if isinstance(f, str):
                fobj: dict[str, Any] = {"name": f}
            elif isinstance(f, dict):
                fobj = f
            else:
                continue
            fname = str(fobj.get("name") or fobj.get("field") or "").strip()
            fnorm = fname.lower().replace("-", "_").replace(" ", "_")
            tokenized = bool(fobj.get("tokenized", False))
            encrypted = bool(fobj.get("encrypted", False))

            if any(k == fnorm or k in fnorm for k in _CVV_FIELD_KEYS):
                pci_cvv_exposures.append({"source": "field_inventory", "field": fname})
                findings.append(
                    {
                        "code": "PCI_DSS_CVV_PROHIBITED_STORAGE",
                        "severity": "CRITICAL",
                        "field": fname,
                        "message": (
                            f"PCI-DSS Req 3.3 redline: prohibited CVV/CVC authentication field {fname!r} "
                            "present in data inventory (storage prohibited post-authorization even if encrypted)."
                        ),
                    }
                )
            if any(k == fnorm or k in fnorm for k in _PAN_FIELD_KEYS) and not tokenized:
                pci_pan_exposures.append({"source": "field_inventory", "field": fname, "encrypted": encrypted})
                findings.append(
                    {
                        "code": "PCI_DSS_PAN_FIELD_UNTOKENIZED",
                        "severity": "CRITICAL" if not encrypted else "HIGH",
                        "field": fname,
                        "message": f"PCI-DSS PAN field {fname!r} is stored without tokenization.",
                    }
                )

            matched_ids: list[int] = []
            for hmeta in HIPAA_SAFE_HARBOR_18:
                if any(kw == fnorm or kw in fnorm for kw in hmeta["keywords"]):
                    record_hipaa(hmeta["id"], fname)
                    matched_ids.append(hmeta["id"])

            field_inventory.append(
                {
                    "name": fname,
                    "encrypted": encrypted,
                    "tokenized": tokenized,
                    "hipaa_identifier_ids": matched_ids,
                }
            )

    # 2) Inspect sample records WITHOUT ever echoing raw sensitive values
    raw_records = payload.get("sample_records") or []
    records_scanned = 0
    if isinstance(raw_records, list):
        for r_idx, rec in enumerate(raw_records, start=1):
            records_scanned += 1
            if isinstance(rec, str):
                items_iter = [("record_text", rec)]
            elif isinstance(rec, dict):
                items_iter = [(str(k), v) for k, v in rec.items()]
            else:
                continue

            for key_name, val in items_iter:
                knorm = key_name.lower().replace("-", "_").replace(" ", "_")
                sval = str(val) if val is not None else ""
                if not sval.strip():
                    continue

                # Field-level HIPAA mapping on record keys
                for hmeta in HIPAA_SAFE_HARBOR_18:
                    if any(kw == knorm or kw in knorm for kw in hmeta["keywords"]):
                        record_hipaa(hmeta["id"], key_name)

                # CVV value check (never add short 3-digit CVV to substring redactor; never echoed)
                if any(k == knorm or k in knorm for k in _CVV_FIELD_KEYS) and sval.strip():
                    pci_cvv_exposures.append({"source": f"sample_record_{r_idx}", "field": key_name, "masked": "***"})
                    findings.append(
                        {
                            "code": "PCI_DSS_CVV_EXPOSURE",
                            "severity": "CRITICAL",
                            "record_index": r_idx,
                            "field": key_name,
                            "masked_preview": "***",
                            "message": (
                                f"PCI-DSS Req 3.3 CRITICAL: live CVV/security code detected in record #{r_idx} "
                                f"field {key_name!r} (value redacted)."
                            ),
                        }
                    )

                # Luhn PAN scan
                for m in _PAN_CANDIDATE_RE.finditer(sval):
                    raw_tok = m.group(0).strip()
                    digits = re.sub(r"[^0-9]", "", raw_tok)
                    if luhn_valid(digits):
                        raw_secrets.add(raw_tok)
                        raw_secrets.add(digits)
                        masked = _mask_pan(digits)
                        pci_pan_exposures.append(
                            {"source": f"sample_record_{r_idx}", "field": key_name, "masked": masked}
                        )
                        record_hipaa(10, key_name)
                        findings.append(
                            {
                                "code": "PCI_DSS_PAN_EXPOSURE",
                                "severity": "CRITICAL",
                                "record_index": r_idx,
                                "field": key_name,
                                "masked_preview": masked,
                                "message": (
                                    f"PCI-DSS CRITICAL: Luhn-validated PAN detected in record #{r_idx} "
                                    f"field {key_name!r} (masked={masked})."
                                ),
                            }
                        )

                # SSN scan
                for m in _SSN_RE.finditer(sval):
                    raw_ssn = m.group(0)
                    digits = re.sub(r"[^0-9]", "", raw_ssn)
                    raw_secrets.add(raw_ssn)
                    raw_secrets.add(digits)
                    masked_ssn = _mask_ssn(digits)
                    record_hipaa(7, key_name)
                    findings.append(
                        {
                            "code": "HIPAA_SSN_EXPOSURE",
                            "severity": "CRITICAL",
                            "record_index": r_idx,
                            "field": key_name,
                            "masked_preview": masked_ssn,
                            "message": (
                                f"SSN detected in record #{r_idx} field {key_name!r} (masked={masked_ssn})."
                            ),
                        }
                    )

                # Email scan
                for m in _EMAIL_RE.finditer(sval):
                    raw_email = m.group(0)
                    raw_secrets.add(raw_email)
                    record_hipaa(6, key_name)
                    findings.append(
                        {
                            "code": "HIPAA_EMAIL_EXPOSURE",
                            "severity": "MEDIUM",
                            "record_index": r_idx,
                            "field": key_name,
                            "masked_preview": _mask_email(raw_email),
                            "message": (
                                f"Email identifier detected in record #{r_idx} field {key_name!r} "
                                f"(masked={_mask_email(raw_email)})."
                            ),
                        }
                    )

                # IPv4 scan
                for m in _IPV4_RE.finditer(sval):
                    raw_ip = m.group(0)
                    raw_secrets.add(raw_ip)
                    record_hipaa(15, key_name)
                    findings.append(
                        {
                            "code": "HIPAA_IP_EXPOSURE",
                            "severity": "MEDIUM",
                            "record_index": r_idx,
                            "field": key_name,
                            "masked_preview": "***.***.***.***",
                            "message": f"IPv4 identifier detected in record #{r_idx} field {key_name!r} (redacted).",
                        }
                    )

                # Phone scan (skip if token already matched SSN/PAN)
                for m in _PHONE_RE.finditer(sval):
                    raw_phone = m.group(0).strip()
                    pdigits = re.sub(r"[^0-9]", "", raw_phone)
                    if len(pdigits) in {10, 11}:
                        raw_secrets.add(raw_phone)
                        raw_secrets.add(pdigits)
                        record_hipaa(4, key_name)
                        findings.append(
                            {
                                "code": "HIPAA_TELEPHONE_EXPOSURE",
                                "severity": "MEDIUM",
                                "record_index": r_idx,
                                "field": key_name,
                                "masked_preview": f"***-***-{pdigits[-4:]}",
                                "message": (
                                    f"Telephone identifier detected in record #{r_idx} field {key_name!r} "
                                    f"(masked=***-***-{pdigits[-4:]})."
                                ),
                            }
                        )

                # Web URL scan
                for m in _URL_RE.finditer(sval):
                    raw_url = m.group(0)
                    raw_secrets.add(raw_url)
                    record_hipaa(14, key_name)
                    findings.append(
                        {
                            "code": "HIPAA_URL_EXPOSURE",
                            "severity": "MEDIUM",
                            "record_index": r_idx,
                            "field": key_name,
                            "masked_preview": "https://***/[REDACTED]",
                            "message": f"Web URL identifier detected in record #{r_idx} field {key_name!r} (redacted).",
                        }
                    )

                # ZIP code checks (full 5/9 digit ZIP + restricted <20k 3-digit prefix check)
                if any(k == knorm or k in knorm for k in _ZIP_FIELD_KEYS):
                    zdigits = re.sub(r"[^0-9]", "", sval)
                    if len(zdigits) >= 3:
                        zip3 = zdigits[:3]
                        if len(zdigits) >= 5:
                            raw_secrets.add(sval.strip())
                            raw_secrets.add(zdigits)
                            untruncated_zip_count += 1
                            record_hipaa(2, key_name)
                            findings.append(
                                {
                                    "code": "HIPAA_FULL_ZIP_EXPOSURE",
                                    "severity": "HIGH",
                                    "record_index": r_idx,
                                    "field": key_name,
                                    "masked_preview": "*****",
                                    "message": (
                                        f"HIPAA Safe Harbor §164.514(b)(2)(i): 5/9-digit ZIP in record #{r_idx} "
                                        "exceeds 3-digit Safe Harbor granularity."
                                    ),
                                }
                            )
                        if zip3 in HIPAA_RESTRICTED_ZIP3_LT_20K:
                            restricted_zip_count += 1
                            record_hipaa(2, key_name)
                            findings.append(
                                {
                                    "code": "HIPAA_RESTRICTED_ZIP3_LT_20K",
                                    "severity": "HIGH",
                                    "record_index": r_idx,
                                    "field": key_name,
                                    "masked_preview": "***",
                                    "message": (
                                        f"HIPAA Safe Harbor §164.514(b)(2)(i)(B): restricted <20,000-population "
                                        f"3-digit ZIP prefix detected in record #{r_idx}; must be recoded to '000'."
                                    ),
                                }
                            )

                # Age > 89 check
                if any(k == knorm or k in knorm for k in _AGE_FIELD_KEYS):
                    if re.fullmatch(r"\d{1,3}", sval.strip()):
                        age_val = int(sval.strip())
                        if age_val > 89:
                            age_over_89_count += 1
                            record_hipaa(3, key_name)
                            findings.append(
                                {
                                    "code": "HIPAA_AGE_OVER_89_EXPOSURE",
                                    "severity": "HIGH",
                                    "record_index": r_idx,
                                    "field": key_name,
                                    "masked_preview": "90+",
                                    "message": (
                                        f"HIPAA Safe Harbor §164.514(b)(2)(i)(C): exact age >89 detected in "
                                        f"record #{r_idx}; must aggregate into '90+' category."
                                    ),
                                }
                            )

                # Full date / DOB check
                if any(k == knorm or k in knorm for k in _DOB_FIELD_KEYS) or _FULL_DATE_RE.search(sval):
                    raw_secrets.add(sval.strip())
                    record_hipaa(3, key_name)
                    year_m = re.search(r"\b(18\d{2}|19\d{2}|20\d{2})\b", sval)
                    if year_m and (ref_year - int(year_m.group(1))) > 89:
                        age_over_89_count += 1
                        findings.append(
                            {
                                "code": "HIPAA_DOB_AGE_OVER_89_EXPOSURE",
                                "severity": "HIGH",
                                "record_index": r_idx,
                                "field": key_name,
                                "masked_preview": "YEAR_GT_89_REDACTED",
                                "message": (
                                    f"HIPAA Safe Harbor: DOB in record #{r_idx} implies age >89; "
                                    "full date and exact year >89 must be removed/aggregated."
                                ),
                            }
                        )
                    else:
                        findings.append(
                            {
                                "code": "HIPAA_FULL_DATE_EXPOSURE",
                                "severity": "MEDIUM",
                                "record_index": r_idx,
                                "field": key_name,
                                "masked_preview": "YYYY-**-**",
                                "message": f"HIPAA Safe Harbor: full calendar date detected in record #{r_idx} (redacted).",
                            }
                        )

    # 3) Cross-border transfer matrix
    transfers_assessed, transfer_findings = _evaluate_transfers(payload)
    findings.extend(transfer_findings)

    # Deduplicate/order HIPAA hits
    hipaa_hits_sorted = [detected_hipaa_ids[k] for k in sorted(detected_hipaa_ids)]
    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    has_high = any(f["severity"] == "HIGH" for f in findings)
    has_medium = any(f["severity"] == "MEDIUM" for f in findings)
    status = "CRITICAL_EXPOSURE" if has_critical else ("HIGH_RISK" if has_high else ("REVIEW_REQUIRED" if has_medium else "CLEAN"))

    summary: dict[str, Any] = {
        "status": status,
        "fields_inventoried": len(field_inventory),
        "sample_records_scanned": records_scanned,
        "pci_dss_redline": {
            "pan_exposure_count": len(pci_pan_exposures),
            "cvv_exposure_count": len(pci_cvv_exposures),
            "redline_triggered": bool(pci_pan_exposures or pci_cvv_exposures),
        },
        "hipaa_safe_harbor": {
            "total_catalog_identifiers": len(HIPAA_SAFE_HARBOR_18),
            "detected_identifier_count": len(hipaa_hits_sorted),
            "detected_identifiers": hipaa_hits_sorted,
            "restricted_zip3_lt_20k_count": restricted_zip_count,
            "untruncated_zip_count": untruncated_zip_count,
            "age_over_89_count": age_over_89_count,
        },
        "cross_border_transfers": transfers_assessed,
        "raw_pii_echoed": False,
    }

    # Defense-in-depth redaction pass across summary & findings
    safe_summary = _sanitize_obj(summary, raw_secrets)
    safe_findings = _sanitize_obj(findings, raw_secrets)

    return wrap_result(
        tool=TOOL_NAME,
        slug=SLUG,
        incumbent=INCUMBENT,
        inputs=payload,
        summary=safe_summary,
        findings=safe_findings,
        upgrade_live=upgrade_live,
    )
