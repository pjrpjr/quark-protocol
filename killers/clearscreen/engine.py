"""ClearScreen — Offline sanctions/entity fuzzy matcher, EIN/LEI validator & FCRA §611 guard."""

from __future__ import annotations

from collections import Counter
import csv
import io
import json
import re
from typing import Any
import unicodedata

from .._common import wrap_result

SLUG = "clearscreen"
TOOL_NAME = "ClearScreen"
INCUMBENT = "Castellum.AI"
INCUMBENT_PRICING_URL = "https://www.castellum.ai/"

# Common Cyrillic / Greek / Latin homoglyph folding table for deterministic NFKD normalization
_CONFUSABLE_MAP: dict[str, str] = {
    "\u0410": "A", "\u0430": "a",
    "\u0412": "B", "\u0432": "b",
    "\u0415": "E", "\u0435": "e",
    "\u0401": "E", "\u0451": "e",
    "\u041a": "K", "\u043a": "k",
    "\u041c": "M", "\u043c": "m",
    "\u041d": "H", "\u043d": "h",
    "\u041e": "O", "\u043e": "o",
    "\u0420": "P", "\u0440": "p",
    "\u0421": "C", "\u0441": "c",
    "\u0422": "T", "\u0442": "t",
    "\u0423": "Y", "\u0443": "y",
    "\u0425": "X", "\u0445": "x",
    "\u0406": "I", "\u0456": "i",
    "\u0408": "J", "\u0458": "j",
    "\u0405": "S", "\u0455": "s",
    "\u00df": "ss", "\u00f8": "o", "\u00d8": "O",
    "\u00e6": "ae", "\u00c6": "AE",
    "\u0153": "oe", "\u0152": "OE",
    "\u0142": "l", "\u0141": "L",
    "\u0111": "d", "\u0110": "D",
}
_CONFUSABLE_TRANS = str.maketrans(_CONFUSABLE_MAP)

_CORP_STOPWORDS: frozenset[str] = frozenset({
    "inc", "incorporated", "llc", "ltd", "limited", "corp", "corporation",
    "co", "company", "plc", "gmbh", "ag", "sa", "sarl", "pte", "bv", "nv",
    "jsc", "pjsc", "ao", "oao", "ooo", "zao", "the", "of",
})

# Invalid 2-digit IRS EIN prefixes per IRS campus assignment rules
INVALID_EIN_PREFIXES: frozenset[str] = frozenset({
    "00", "07", "08", "09", "17", "18", "19", "28", "29",
    "49", "69", "70", "78", "79", "89", "96", "97",
})

# Comprehensive OFAC embargoed & occupied territory identifiers
COMPREHENSIVE_SANCTIONED_JURISDICTIONS: dict[str, str] = {
    "CU": "Cuba (OFAC CACR comprehensive embargo)",
    "IR": "Iran (OFAC ITSR comprehensive embargo)",
    "KP": "North Korea (OFAC NKSR / UNSCR comprehensive embargo)",
    "SY": "Syria (OFAC SySR / residual sanctions review required)",
    "CRIMEA": "Crimea Region of Ukraine (OFAC EO 13685 comprehensive embargo)",
    "DONETSK": "Donetsk People's Republic Region (OFAC EO 14065 embargo)",
    "LUHANSK": "Luhansk People's Republic Region (OFAC EO 14065 embargo)",
    "DNR": "Donetsk Region (OFAC EO 14065 embargo)",
    "LNR": "Luhansk Region (OFAC EO 14065 embargo)",
    "SEVASTOPOL": "Sevastopol Region (OFAC EO 13685 comprehensive embargo)",
}

# High-risk sectoral / BIS Entity List Tier-4 / FATF high-risk jurisdictions
HIGH_RISK_JURISDICTIONS: dict[str, str] = {
    "RU": "Russian Federation (OFAC sectoral/SSI & BIS Russia export controls)",
    "BY": "Belarus (OFAC Belarus sanctions & BIS export controls)",
    "MM": "Myanmar / Burma (OFAC Burma sanctions)",
    "VE": "Venezuela (OFAC Venezuela sectoral/regime sanctions)",
    "AF": "Afghanistan (OFAC counter-terrorism & banking risk)",
    "SD": "Sudan (OFAC Darfur / Sudan sanctions)",
    "SS": "South Sudan (OFAC South Sudan sanctions)",
    "YE": "Yemen (OFAC Yemen sanctions)",
    "SO": "Somalia (OFAC Somalia sanctions)",
    "LY": "Libya (OFAC Libya sanctions)",
    "IQ": "Iraq (OFAC Iraq stabilization restrictions)",
    "LB": "Lebanon (OFAC Hezbollah/Lebanon targeted sanctions)",
    "ZW": "Zimbabwe (OFAC targeted regime risk)",
    "NI": "Nicaragua (OFAC Nicaragua sanctions)",
}

# Offline illustrative baseline entries (supplemented by user-supplied OFAC/BIS JSON or CSV)
DEFAULT_OFFLINE_WATCHLIST: list[dict[str, Any]] = [
    {
        "id": "OFAC-DEMO-001",
        "list_type": "OFAC_SDN",
        "program": "RUSSIA-EO14024",
        "name": "Sberbank of Russia",
        "aliases": ["Sberbank", "PAO Sberbank", "Savings Bank of the Russian Federation"],
        "country": "RU",
    },
    {
        "id": "OFAC-DEMO-002",
        "list_type": "OFAC_SDN",
        "program": "RUSSIA-EO14024",
        "name": "VTB Bank Public Joint Stock Company",
        "aliases": ["VTB Bank", "Bank VTB PJSC", "JSC VTB Bank"],
        "country": "RU",
    },
    {
        "id": "BIS-DEMO-003",
        "list_type": "BIS_ENTITY_LIST",
        "program": "EAR-ENTITY-LIST",
        "name": "Huawei Technologies Co., Ltd.",
        "aliases": ["Huawei Technologies", "Huawei Device Co Ltd"],
        "country": "CN",
    },
    {
        "id": "OFAC-DEMO-004",
        "list_type": "OFAC_SDN",
        "program": "IRAN",
        "name": "National Iranian Oil Company",
        "aliases": ["NIOC", "Sherkat-e Melli-ye Naft-e Iran"],
        "country": "IR",
    },
    {
        "id": "OFAC-DEMO-005",
        "list_type": "OFAC_SDN",
        "program": "DPRK3",
        "name": "Korea Mining Development Trading Corporation",
        "aliases": ["KOMID", "Changgwang Sinyong Corporation"],
        "country": "KP",
    },
]

_SOUNDEX_MAP = {
    **dict.fromkeys("bfpv", "1"),
    **dict.fromkeys("cgjkqsxz", "2"),
    **dict.fromkeys("dt", "3"),
    "l": "4",
    **dict.fromkeys("mn", "5"),
    "r": "6",
}


def normalize_nfkd(text: str, strip_corp_suffixes: bool = False) -> str:
    """Deterministically normalize Unicode text via NFKD, homoglyph fold & punctuation removal."""
    folded = str(text or "").translate(_CONFUSABLE_TRANS)
    decomposed = unicodedata.normalize("NFKD", folded)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    lowered = stripped.lower()
    alnum = re.sub(r"[^a-z0-9\s]+", " ", lowered)
    tokens = alnum.split()
    if strip_corp_suffixes:
        core_tokens = [t for t in tokens if t not in _CORP_STOPWORDS]
        if core_tokens:
            tokens = core_tokens
    return " ".join(tokens)


def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance using O(min(m, n)) space."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def levenshtein_ratio(a: str, b: str) -> float:
    """Compute normalized Levenshtein similarity in [0.0, 1.0]."""
    if not a and not b:
        return 1.0
    max_len = max(len(a), len(b))
    if max_len == 0:
        return 1.0
    return round(1.0 - (levenshtein_distance(a, b) / max_len), 4)


def token_jaccard(a: str, b: str) -> float:
    """Compute Jaccard similarity over whitespace tokens."""
    ta = set(a.split())
    tb = set(b.split())
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return round(len(ta & tb) / len(ta | tb), 4)


def bigram_dice(a: str, b: str) -> float:
    """Compute Sorensen-Dice coefficient over character bigrams."""
    ca = a.replace(" ", "")
    cb = b.replace(" ", "")
    if not ca and not cb:
        return 1.0
    if len(ca) < 2 or len(cb) < 2:
        return 1.0 if ca == cb else 0.0
    ba = Counter(ca[i : i + 2] for i in range(len(ca) - 1))
    bb = Counter(cb[i : i + 2] for i in range(len(cb) - 1))
    overlap = sum((ba & bb).values())
    total = sum(ba.values()) + sum(bb.values())
    return round((2.0 * overlap) / total, 4) if total else 0.0


def soundex(word: str) -> str:
    """Compute 4-character American Soundex code for an ASCII-folded token."""
    cleaned = re.sub(r"[^a-z]", "", word.lower())
    if not cleaned:
        return ""
    first = cleaned[0].upper()
    encoded: list[str] = []
    prev_code = _SOUNDEX_MAP.get(cleaned[0], "")
    for ch in cleaned[1:]:
        code = _SOUNDEX_MAP.get(ch, "")
        if code:
            if code != prev_code:
                encoded.append(code)
            prev_code = code
        elif ch not in "hw":
            prev_code = ""
    return (first + "".join(encoded) + "000")[:4]


def soundex_similarity(a: str, b: str) -> float:
    """Compute token-level Soundex Jaccard similarity."""
    sa = {soundex(t) for t in a.split() if soundex(t)}
    sb = {soundex(t) for t in b.split() if soundex(t)}
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return round(len(sa & sb) / len(sa | sb), 4)


def score_entity_pair(query_name: str, candidate_name: str) -> dict[str, Any]:
    """Score two entity names across NFKD normalizations and all 4 fuzzy metrics."""
    q_full = normalize_nfkd(query_name, strip_corp_suffixes=False)
    c_full = normalize_nfkd(candidate_name, strip_corp_suffixes=False)
    q_core = normalize_nfkd(query_name, strip_corp_suffixes=True)
    c_core = normalize_nfkd(candidate_name, strip_corp_suffixes=True)

    lev_full = levenshtein_ratio(q_full, c_full)
    jac_full = token_jaccard(q_full, c_full)
    dice_full = bigram_dice(q_full, c_full)
    snd_full = soundex_similarity(q_full, c_full)
    comp_full = 0.35 * lev_full + 0.25 * jac_full + 0.25 * dice_full + 0.15 * snd_full

    lev_core = levenshtein_ratio(q_core, c_core)
    jac_core = token_jaccard(q_core, c_core)
    dice_core = bigram_dice(q_core, c_core)
    snd_core = soundex_similarity(q_core, c_core)
    comp_core = 0.35 * lev_core + 0.25 * jac_core + 0.25 * dice_core + 0.15 * snd_core

    if comp_core >= comp_full:
        metrics = {
            "levenshtein_ratio": lev_core,
            "token_jaccard": jac_core,
            "bigram_dice": dice_core,
            "soundex_similarity": snd_core,
            "composite_score": round(comp_core, 4),
            "normalized_query": q_core,
            "normalized_candidate": c_core,
        }
    else:
        metrics = {
            "levenshtein_ratio": lev_full,
            "token_jaccard": jac_full,
            "bigram_dice": dice_full,
            "soundex_similarity": snd_full,
            "composite_score": round(comp_full, 4),
            "normalized_query": q_full,
            "normalized_candidate": c_full,
        }
    metrics["exact_normalized_match"] = bool(q_full and (q_full == c_full or q_core == c_core))
    return metrics


def validate_ein_tin(raw_ein: Any, tin_type: str = "EIN") -> dict[str, Any]:
    """Validate IRS EIN prefix & format (or SSN/ITIN format if specified)."""
    val = str(raw_ein or "").strip()
    kind = str(tin_type or "EIN").strip().upper()
    if not val:
        return {"provided": False, "valid": None, "tin_type": kind, "reasons": []}

    digits = re.sub(r"[^0-9]", "", val)
    reasons: list[str] = []

    if kind == "EIN":
        if not re.fullmatch(r"\d{2}-\d{7}", val):
            if len(digits) == 9:
                reasons.append("missing_hyphen_expected_XX-XXXXXXX")
            else:
                reasons.append("invalid_ein_length_expected_9_digits")
        if len(digits) == 9:
            prefix = digits[:2]
            serial = digits[2:]
            if prefix in INVALID_EIN_PREFIXES:
                reasons.append(f"invalid_irs_ein_prefix:{prefix}")
            if digits in {"123456789", "000000000", "999999999"} or len(set(serial)) == 1:
                reasons.append("placeholder_or_repeating_ein_digits")
        return {
            "provided": True,
            "tin_type": "EIN",
            "valid": len(reasons) == 0,
            "prefix": digits[:2] if len(digits) >= 2 else "",
            "masked": f"{digits[:2]}-***{digits[-4:]}" if len(digits) == 9 else "***",
            "reasons": reasons,
        }

    # SSN / ITIN validation
    if len(digits) != 9:
        reasons.append("invalid_tin_length_expected_9_digits")
    else:
        area, group, serial = digits[:3], digits[3:5], digits[5:]
        if kind == "ITIN" and not area.startswith("9"):
            reasons.append("itin_must_begin_with_9")
        if area in {"000", "666"} or (kind == "SSN" and int(area) >= 900):
            reasons.append(f"invalid_ssn_area:{area}")
        if group == "00" or serial == "0000":
            reasons.append("invalid_zero_group_or_serial")
    return {
        "provided": True,
        "tin_type": kind,
        "valid": len(reasons) == 0,
        "masked": f"***-**-{digits[-4:]}" if len(digits) == 9 else "***",
        "reasons": reasons,
    }


def validate_lei(raw_lei: Any) -> dict[str, Any]:
    """Validate ISO 17442 Legal Entity Identifier format and ISO 7064 MOD-97-10 checksum."""
    lei = str(raw_lei or "").strip().upper()
    if not lei:
        return {"provided": False, "valid": None, "reasons": []}

    reasons: list[str] = []
    if len(lei) != 20:
        reasons.append(f"invalid_lei_length:{len(lei)}_expected_20")
    if not re.fullmatch(r"[0-9A-Z]{18}[0-9]{2}", lei):
        reasons.append("invalid_lei_character_pattern")

    mod97_remainder: int | None = None
    if len(lei) == 20 and re.fullmatch(r"[0-9A-Z]{20}", lei):
        if lei[4:6] != "00":
            reasons.append("reserved_digits_5_6_not_00")
        numeric_str = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in lei)
        mod97_remainder = int(numeric_str) % 97
        if mod97_remainder != 1:
            reasons.append(f"iso17442_mod97_checksum_failed_remainder_{mod97_remainder}")

    return {
        "provided": True,
        "lei": lei,
        "valid": len(reasons) == 0,
        "lou_prefix": lei[:4] if len(lei) >= 4 else "",
        "mod97_remainder": mod97_remainder,
        "reasons": reasons,
    }


def _load_watchlist(payload: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    include_defaults = payload.get("include_default_watchlist", True)
    if include_defaults:
        records.extend(DEFAULT_OFFLINE_WATCHLIST)

    custom_list = payload.get("watchlist")
    if isinstance(custom_list, list):
        for entry in custom_list:
            if isinstance(entry, dict) and entry.get("name"):
                records.append(entry)

    w_json = payload.get("watchlist_json")
    if isinstance(w_json, str) and w_json.strip():
        parsed = json.loads(w_json)
        if isinstance(parsed, list):
            for entry in parsed:
                if isinstance(entry, dict) and entry.get("name"):
                    records.append(entry)

    w_csv = payload.get("watchlist_csv")
    if isinstance(w_csv, str) and w_csv.strip():
        reader = csv.DictReader(io.StringIO(w_csv.strip()))
        for idx, row in enumerate(reader, start=1):
            name = (row.get("name") or "").strip()
            if not name:
                continue
            raw_aliases = (row.get("aliases") or "").strip()
            aliases = [a.strip() for a in re.split(r"[;|]", raw_aliases) if a.strip()] if raw_aliases else []
            records.append(
                {
                    "id": (row.get("id") or f"CSV-{idx}").strip(),
                    "list_type": (row.get("list_type") or "CUSTOM_CSV").strip(),
                    "program": (row.get("program") or "CUSTOM").strip(),
                    "name": name,
                    "aliases": aliases,
                    "country": (row.get("country") or "").strip().upper(),
                }
            )
    return records


def run(payload: dict[str, Any], upgrade_live: bool = False) -> dict[str, Any]:
    """Execute ClearScreen offline sanctions, EIN/LEI, jurisdiction & FCRA §611 screening."""
    if not isinstance(payload, dict):
        raise ValueError("ClearScreen payload must be a JSON object")

    entity = payload.get("entity") if isinstance(payload.get("entity"), dict) else payload
    entity_name = str(entity.get("name") or entity.get("entity_name") or "").strip()
    if not entity_name:
        raise ValueError("ClearScreen requires 'entity.name' (or top-level 'name')")

    threshold = float(payload.get("match_threshold", 0.68))
    watchlist = _load_watchlist(payload)
    findings: list[dict[str, Any]] = []

    matches: list[dict[str, Any]] = []
    for rec in watchlist:
        names_to_check = [str(rec.get("name", ""))]
        aliases = rec.get("aliases")
        if isinstance(aliases, list):
            names_to_check.extend(str(a) for a in aliases if a)

        best_metrics: dict[str, Any] | None = None
        best_matched_term = ""
        for cand in names_to_check:
            if not cand.strip():
                continue
            m = score_entity_pair(entity_name, cand)
            if best_metrics is None or m["composite_score"] > best_metrics["composite_score"]:
                best_metrics = m
                best_matched_term = cand

        if best_metrics and (best_metrics["composite_score"] >= threshold or best_metrics["exact_normalized_match"]):
            matches.append(
                {
                    "watchlist_id": str(rec.get("id") or ""),
                    "list_type": str(rec.get("list_type") or "WATCHLIST"),
                    "program": str(rec.get("program") or ""),
                    "watchlist_name": str(rec.get("name") or ""),
                    "matched_term": best_matched_term,
                    "country": str(rec.get("country") or "").upper(),
                    "metrics": best_metrics,
                }
            )

    matches.sort(key=lambda x: x["metrics"]["composite_score"], reverse=True)
    for m in matches:
        score = m["metrics"]["composite_score"]
        sev = "CRITICAL" if (m["metrics"]["exact_normalized_match"] or score >= 0.88) else "HIGH"
        findings.append(
            {
                "code": "WATCHLIST_ENTITY_MATCH",
                "severity": sev,
                "watchlist_id": m["watchlist_id"],
                "list_type": m["list_type"],
                "program": m["program"],
                "matched_term": m["matched_term"],
                "metrics": m["metrics"],
                "message": (
                    f"Entity {entity_name!r} matched {m['list_type']} entry {m['watchlist_name']!r} "
                    f"(score={score:.4f}, lev={m['metrics']['levenshtein_ratio']:.4f}, "
                    f"jacc={m['metrics']['token_jaccard']:.4f}, dice={m['metrics']['bigram_dice']:.4f}, "
                    f"soundex={m['metrics']['soundex_similarity']:.4f})."
                ),
            }
        )

    # Jurisdiction checks
    jurisdictions: list[str] = []
    for key in ("country", "jurisdiction", "region", "address_country"):
        v = str(entity.get(key) or "").strip().upper()
        if v:
            jurisdictions.append(v)
    extra_j = entity.get("jurisdictions") or payload.get("jurisdictions")
    if isinstance(extra_j, list):
        jurisdictions.extend(str(j).strip().upper() for j in extra_j if j)
    jurisdictions = list(dict.fromkeys(jurisdictions))

    jurisdiction_hits: list[dict[str, str]] = []
    for jur in jurisdictions:
        if jur in COMPREHENSIVE_SANCTIONED_JURISDICTIONS:
            desc = COMPREHENSIVE_SANCTIONED_JURISDICTIONS[jur]
            jurisdiction_hits.append({"jurisdiction": jur, "tier": "COMPREHENSIVE_EMBARGO", "detail": desc})
            findings.append(
                {
                    "code": "SANCTIONED_JURISDICTION_COMPREHENSIVE",
                    "severity": "CRITICAL",
                    "jurisdiction": jur,
                    "message": f"Comprehensive sanctions jurisdiction hit: {jur} — {desc}",
                }
            )
        elif jur in HIGH_RISK_JURISDICTIONS:
            desc = HIGH_RISK_JURISDICTIONS[jur]
            jurisdiction_hits.append({"jurisdiction": jur, "tier": "HIGH_RISK_SECTORAL", "detail": desc})
            findings.append(
                {
                    "code": "SANCTIONED_JURISDICTION_HIGH_RISK",
                    "severity": "HIGH",
                    "jurisdiction": jur,
                    "message": f"High-risk / sectoral sanctions jurisdiction: {jur} — {desc}",
                }
            )

    # EIN / TIN validation
    tin_res = validate_ein_tin(
        entity.get("ein") or entity.get("tin"),
        tin_type=str(entity.get("tin_type") or "EIN"),
    )
    if tin_res["provided"] and not tin_res["valid"]:
        findings.append(
            {
                "code": "INVALID_EIN_TIN",
                "severity": "HIGH",
                "reasons": tin_res["reasons"],
                "message": f"IRS {tin_res['tin_type']} validation failed: {', '.join(tin_res['reasons'])}",
            }
        )

    # LEI MOD-97-10 validation
    lei_res = validate_lei(entity.get("lei"))
    if lei_res["provided"] and not lei_res["valid"]:
        findings.append(
            {
                "code": "INVALID_ISO17442_LEI",
                "severity": "HIGH",
                "reasons": lei_res["reasons"],
                "message": f"ISO 17442 LEI validation failed: {', '.join(lei_res['reasons'])}",
            }
        )

    # FCRA §611 Adjudication Guard
    fcra_covered = bool(payload.get("fcra_covered", False) or payload.get("employment_or_credit_purpose", False))
    human_verified = bool(payload.get("human_reviewer_verified", False) and payload.get("adjudication_ticket_id"))
    fuzzy_hits_present = any(not m["metrics"]["exact_normalized_match"] for m in matches)
    requires_human_adjudication = bool((matches or jurisdiction_hits or fcra_covered) and not human_verified)
    auto_adverse_action_blocked = bool(matches or fcra_covered)

    if requires_human_adjudication and (matches or fcra_covered):
        findings.append(
            {
                "code": "FCRA_611_ADJUDICATION_GUARD",
                "severity": "MEDIUM" if not fuzzy_hits_present else "HIGH",
                "fcra_covered": fcra_covered,
                "auto_adverse_action_blocked": True,
                "requires_human_adjudication": True,
                "message": (
                    "FCRA §611 (15 U.S.C. §1681i) adjudication guard active: automated adverse action or "
                    "debarment is blocked without human secondary-identifier verification and dispute/notice workflow."
                ),
            }
        )

    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    has_high = any(f["severity"] == "HIGH" for f in findings)
    if has_critical or matches or any(j["tier"] == "COMPREHENSIVE_EMBARGO" for j in jurisdiction_hits):
        screening_status = "HOLD_MATCH_REVIEW" if requires_human_adjudication else "BLOCKED_CONFIRMED_HIT"
    elif has_high or jurisdiction_hits:
        screening_status = "REVIEW_REQUIRED"
    else:
        screening_status = "CLEAR"

    summary: dict[str, Any] = {
        "entity_name": entity_name,
        "normalized_nfkd": normalize_nfkd(entity_name, strip_corp_suffixes=False),
        "normalized_core": normalize_nfkd(entity_name, strip_corp_suffixes=True),
        "screening_status": screening_status,
        "watchlist_records_scanned": len(watchlist),
        "match_count": len(matches),
        "matches": matches,
        "jurisdictions_checked": jurisdictions,
        "jurisdiction_hits": jurisdiction_hits,
        "ein_tin_validation": tin_res,
        "lei_validation": lei_res,
        "fcra_611_guard": {
            "fcra_covered": fcra_covered,
            "requires_human_adjudication": requires_human_adjudication,
            "auto_adverse_action_blocked": auto_adverse_action_blocked,
            "human_reviewer_verified": human_verified,
        },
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
