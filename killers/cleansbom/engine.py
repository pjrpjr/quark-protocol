"""CleanSBOM — Offline SPDX/CycloneDX parser, recursive-descent expression evaluator & M&A contagion verifier."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .._common import wrap_result

SLUG = "cleansbom"
TOOL_NAME = "CleanSBOM"
INCUMBENT = "FOSSA"
INCUMBENT_PRICING_URL = "https://fossa.com/pricing"

RISK_RANK: dict[str, int] = {
    "PERMISSIVE": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "UNKNOWN": 3,
    "CRITICAL": 4,
}

# Risk rank specifically for AST min/max comparison (UNKNOWN treated conservatively vs PERMISSIVE/MEDIUM)
CRITICAL_LICENSES: frozenset[str] = frozenset({
    "AGPL-1.0",
    "AGPL-1.0-only",
    "AGPL-1.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "SSPL-1.0",
})

HIGH_LICENSES: frozenset[str] = frozenset({
    "GPL-1.0",
    "GPL-1.0-only",
    "GPL-1.0-or-later",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "EUPL-1.0",
    "EUPL-1.1",
    "EUPL-1.2",
    "OSL-1.0",
    "OSL-2.0",
    "OSL-2.1",
    "OSL-3.0",
    "CPAL-1.0",
    "QPL-1.0",
    "Sleepycat",
    "RPL-1.5",
    "Watcom-1.0",
})

MEDIUM_LICENSES: frozenset[str] = frozenset({
    "LGPL-2.0",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MPL-1.0",
    "MPL-1.1",
    "MPL-2.0",
    "MPL-2.0-no-copyleft-exception",
    "BUSL-1.1",
    "BSL-1.1",  # Common shorthand for Business Source License 1.1 (distinct from Boost BSL-1.0)
    "EPL-1.0",
    "EPL-2.0",
    "CDDL-1.0",
    "CDDL-1.1",
    "CPL-1.0",
    "IPL-1.0",
    "CC-BY-SA-3.0",
    "CC-BY-SA-4.0",
    "Elastic-2.0",
})

PERMISSIVE_LICENSES: frozenset[str] = frozenset({
    "MIT",
    "MIT-0",
    "MIT-CMU",
    "Apache-1.1",
    "Apache-2.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-2-Clause-Patent",
    "BSD-3-Clause",
    "BSD-3-Clause-Clear",
    "BSD-4-Clause",
    "ISC",
    "Unlicense",
    "0BSD",
    "CC0-1.0",
    "CC-BY-4.0",
    "Zlib",
    "BSL-1.0",  # Boost Software License 1.0 (permissive)
    "PSF-2.0",
    "Python-2.0",
    "PostgreSQL",
    "NCSA",
    "Artistic-2.0",
    "WTFPL",
    "BlueOak-1.0.0",
    "OpenSSL",
    "X11",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "bzip2-1.0.6",
    "curl",
})

# Linking / compiler exceptions that soften strong GPL copyleft
SOFTENING_EXCEPTIONS_TO_MEDIUM: frozenset[str] = frozenset({
    "Classpath-exception-2.0",
    "GCC-exception-2.0",
    "GCC-exception-3.1",
    "Universal-FOSS-exception-1.0",
    "Libtool-exception",
    "openvpn-openssl-exception",
})

SOFTENING_EXCEPTIONS_TO_PERMISSIVE: frozenset[str] = frozenset({
    "Autoconf-exception-2.0",
    "Autoconf-exception-3.0",
    "Bison-exception-2.2",
    "LLVM-exception",
    "Swift-exception",
})

LICENSE_NAME_MAP: dict[str, str] = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "isc license": "ISC",
    "boost software license 1.0": "BSL-1.0",
    "business source license 1.1": "BUSL-1.1",
    "mozilla public license 2.0": "MPL-2.0",
    "eclipse public license 2.0": "EPL-2.0",
    "gnu general public license v2.0": "GPL-2.0-only",
    "gnu general public license v3.0": "GPL-3.0-only",
    "gnu lesser general public license v2.1": "LGPL-2.1-only",
    "gnu lesser general public license v3.0": "LGPL-3.0-only",
    "gnu affero general public license v3.0": "AGPL-3.0-only",
    "server side public license": "SSPL-1.0",
    "european union public licence 1.2": "EUPL-1.2",
}

_CASE_LOOKUP: dict[str, tuple[str, str]] = {}
for _lic in CRITICAL_LICENSES:
    _CASE_LOOKUP[_lic.lower()] = (_lic, "CRITICAL")
for _lic in HIGH_LICENSES:
    _CASE_LOOKUP[_lic.lower()] = (_lic, "HIGH")
for _lic in MEDIUM_LICENSES:
    _CASE_LOOKUP[_lic.lower()] = (_lic, "MEDIUM")
for _lic in PERMISSIVE_LICENSES:
    _CASE_LOOKUP[_lic.lower()] = (_lic, "PERMISSIVE")

_VALID_DISTRIBUTION_CONTEXTS: dict[str, str] = {
    "saas_network": "saas_network",
    "saas": "saas_network",
    "network": "saas_network",
    "cloud": "saas_network",
    "distributed_binary": "distributed_binary",
    "distributed": "distributed_binary",
    "binary": "distributed_binary",
    "on_prem": "distributed_binary",
    "desktop": "distributed_binary",
    "embedded": "distributed_binary",
    "internal_only": "internal_only",
    "internal": "internal_only",
}

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9._:/-]+\+?)\s*")


class SpdxParseError(ValueError):
    """Raised when an SPDX license expression cannot be parsed."""


@dataclass(frozen=True)
class EvalOutcome:
    tier: str
    effective_licenses: tuple[str, ...]
    notes: tuple[str, ...] = ()


class _SpdxParser:
    """Recursive-descent SPDX license expression parser (OR < AND < WITH)."""

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> tuple[str, Any]:
        if not self.tokens:
            raise SpdxParseError("Empty license expression")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise SpdxParseError(f"Unexpected trailing token: {self.tokens[self.pos]!r}")
        return node

    def _parse_or(self) -> tuple[str, Any]:
        items = [self._parse_and()]
        while (tok := self.peek()) is not None and tok.upper() == "OR":
            self.consume()
            items.append(self._parse_and())
        return items[0] if len(items) == 1 else ("OR", items)

    def _parse_and(self) -> tuple[str, Any]:
        items = [self._parse_with()]
        while (tok := self.peek()) is not None and tok.upper() == "AND":
            self.consume()
            items.append(self._parse_with())
        return items[0] if len(items) == 1 else ("AND", items)

    def _parse_with(self) -> tuple[str, Any]:
        base = self._parse_primary()
        if (tok := self.peek()) is not None and tok.upper() == "WITH":
            self.consume()
            exc = self.peek()
            if exc is None or exc in {"(", ")"} or exc.upper() in {"AND", "OR", "WITH"}:
                raise SpdxParseError("Expected exception identifier after WITH")
            self.consume()
            return ("WITH", (base, exc))
        return base

    def _parse_primary(self) -> tuple[str, Any]:
        tok = self.peek()
        if tok is None:
            raise SpdxParseError("Unexpected end of expression")
        if tok == "(":
            self.consume()
            inner = self._parse_or()
            if self.peek() != ")":
                raise SpdxParseError("Missing closing parenthesis ')'")
            self.consume()
            return inner
        if tok == ")" or tok.upper() in {"AND", "OR", "WITH"}:
            raise SpdxParseError(f"Unexpected token {tok!r} where license ID was expected")
        self.consume()
        return ("LIC", tok)


def _tokenize_spdx(expr: str) -> list[str]:
    tokens: list[str] = []
    idx = 0
    n = len(expr)
    while idx < n:
        if expr[idx].isspace():
            idx += 1
            continue
        m = _TOKEN_RE.match(expr, idx)
        if not m:
            raise SpdxParseError(f"Invalid character in SPDX expression near {expr[idx:idx+12]!r}")
        tokens.append(m.group(1))
        idx = m.end()
    return tokens


def _classify_leaf_license(raw_id: str) -> EvalOutcome:
    cleaned = raw_id.strip()
    if not cleaned or cleaned.upper() in {"NONE", "NOASSERTION", "UNKNOWN"}:
        return EvalOutcome(tier="UNKNOWN", effective_licenses=(cleaned or "UNKNOWN",))

    if cleaned.startswith("LicenseRef-") or cleaned.startswith("DocumentRef-"):
        return EvalOutcome(
            tier="UNKNOWN",
            effective_licenses=(cleaned,),
            notes=("Custom LicenseRef requires manual legal review",),
        )

    lookup_key = cleaned.rstrip("+").lower()
    if lookup_key in _CASE_LOOKUP:
        canon, tier = _CASE_LOOKUP[lookup_key]
        return EvalOutcome(tier=tier, effective_licenses=(canon,))

    # Handle -only / -or-later fallback match
    for suffix in ("-only", "-or-later"):
        if lookup_key.endswith(suffix):
            stem = lookup_key[: -len(suffix)]
            if stem in _CASE_LOOKUP:
                canon, tier = _CASE_LOOKUP[stem]
                return EvalOutcome(tier=tier, effective_licenses=(canon,))

    return EvalOutcome(
        tier="UNKNOWN",
        effective_licenses=(cleaned,),
        notes=(f"Unrecognized SPDX identifier: {cleaned}",),
    )


def _eval_ast(node: tuple[str, Any]) -> EvalOutcome:
    kind, payload = node
    if kind == "LIC":
        return _classify_leaf_license(payload)

    if kind == "WITH":
        base_node, exc_id = payload
        base_out = _eval_ast(base_node)
        exc_lower = exc_id.lower()
        tier = base_out.tier
        notes = list(base_out.notes)
        if exc_lower in {e.lower() for e in SOFTENING_EXCEPTIONS_TO_PERMISSIVE}:
            tier = "PERMISSIVE"
            notes.append(f"Exception {exc_id} neutralizes copyleft contagion")
        elif exc_lower in {e.lower() for e in SOFTENING_EXCEPTIONS_TO_MEDIUM} and base_out.tier == "HIGH":
            tier = "MEDIUM"
            notes.append(f"Exception {exc_id} limits copyleft propagation to modified library")
        else:
            if tier in {"PERMISSIVE", "MEDIUM"}:
                tier = "MEDIUM"
            notes.append(f"WITH exception {exc_id} requires scope confirmation")
        eff = tuple(f"{lic} WITH {exc_id}" for lic in base_out.effective_licenses)
        return EvalOutcome(tier=tier, effective_licenses=eff, notes=tuple(notes))

    if kind == "AND":
        outcomes = [_eval_ast(child) for child in payload]
        worst = max(outcomes, key=lambda o: RISK_RANK[o.tier])
        merged_lics = tuple(dict.fromkeys(lic for o in outcomes for lic in o.effective_licenses))
        merged_notes = tuple(dict.fromkeys(n for o in outcomes for n in o.notes))
        return EvalOutcome(tier=worst.tier, effective_licenses=merged_lics, notes=merged_notes)

    if kind == "OR":
        outcomes = [_eval_ast(child) for child in payload]
        # Prefer permissive/medium over unknown/high/critical in dual-license choice
        best = min(outcomes, key=lambda o: (RISK_RANK[o.tier], 1 if o.tier == "UNKNOWN" else 0))
        notes = list(best.notes)
        notes.append(f"Dual-license OR evaluated via lowest-contagion option ({', '.join(best.effective_licenses)})")
        return EvalOutcome(tier=best.tier, effective_licenses=best.effective_licenses, notes=tuple(notes))

    return EvalOutcome(tier="UNKNOWN", effective_licenses=("UNKNOWN",))


def evaluate_license_expression(expr: str) -> EvalOutcome:
    """Parse and evaluate an SPDX license expression string using recursive descent."""
    raw = str(expr or "").strip()
    if not raw or raw.upper() in {"NONE", "NOASSERTION", "UNKNOWN"}:
        return EvalOutcome(tier="UNKNOWN", effective_licenses=(raw or "UNKNOWN",))

    mapped = LICENSE_NAME_MAP.get(raw.lower())
    if mapped:
        raw = mapped

    try:
        tokens = _tokenize_spdx(raw)
        ast = _SpdxParser(tokens).parse()
        return _eval_ast(ast)
    except SpdxParseError as exc:
        return EvalOutcome(
            tier="UNKNOWN",
            effective_licenses=(raw,),
            notes=(f"Expression parse warning: {exc}",),
        )


def _verdict_for_component(tier: str, effective_licenses: tuple[str, ...], dist_ctx: str) -> str:
    upper_joined = " ".join(effective_licenses).upper()
    has_eupl = "EUPL-" in upper_joined
    has_busl = "BUSL-" in upper_joined or "BSL-1.1" in upper_joined

    if tier == "CRITICAL":
        return "REVIEW_REQUIRED" if dist_ctx == "internal_only" else "MA_BLOCKER"
    if tier == "HIGH":
        if dist_ctx == "distributed_binary":
            return "MA_BLOCKER"
        if dist_ctx == "saas_network" and has_eupl:
            # EUPL Art. 5 treats remote network communication as distribution
            return "MA_BLOCKER"
        return "REVIEW_REQUIRED"
    if tier == "UNKNOWN":
        return "REVIEW_REQUIRED"
    if tier == "MEDIUM":
        if dist_ctx == "internal_only":
            return "REVIEW_REQUIRED" if has_busl else "PASS"
        return "REVIEW_REQUIRED"
    return "PASS"


def _extract_components_from_spdx(doc: dict[str, Any]) -> tuple[str, str, list[dict[str, Any]]]:
    spec_ver = str(doc.get("spdxVersion") or "SPDX-2.3")
    raw_pkgs = doc.get("packages")
    if not isinstance(raw_pkgs, list):
        raise ValueError("SPDX document requires a 'packages' list")
    comps: list[dict[str, Any]] = []
    for pkg in raw_pkgs:
        if not isinstance(pkg, dict):
            continue
        concluded = str(pkg.get("licenseConcluded") or "").strip()
        declared = str(pkg.get("licenseDeclared") or "").strip()
        if concluded and concluded.upper() not in {"NOASSERTION", "NONE"}:
            expr = concluded
        elif declared and declared.upper() not in {"NOASSERTION", "NONE"}:
            expr = declared
        else:
            expr = concluded or declared or "NOASSERTION"
        comps.append(
            {
                "name": str(pkg.get("name") or pkg.get("SPDXID") or "unnamed-package"),
                "version": str(pkg.get("versionInfo") or ""),
                "license_expression": expr,
                "license_concluded": concluded,
                "license_declared": declared,
                "spdx_id": str(pkg.get("SPDXID") or ""),
            }
        )
    return "SPDX", spec_ver, comps


def _extract_components_from_cyclonedx(doc: dict[str, Any]) -> tuple[str, str, list[dict[str, Any]]]:
    spec_ver = str(doc.get("specVersion") or "1.5")
    raw_comps = doc.get("components")
    if not isinstance(raw_comps, list):
        raise ValueError("CycloneDX BOM requires a 'components' list")
    comps: list[dict[str, Any]] = []
    for comp in raw_comps:
        if not isinstance(comp, dict):
            continue
        licenses_list = comp.get("licenses")
        expr_parts: list[str] = []
        if isinstance(licenses_list, list):
            for entry in licenses_list:
                if not isinstance(entry, dict):
                    continue
                if entry.get("expression"):
                    expr_parts.append(f"({str(entry['expression']).strip()})")
                elif isinstance(entry.get("license"), dict):
                    lic_obj = entry["license"]
                    lic_val = str(lic_obj.get("id") or lic_obj.get("name") or "").strip()
                    if lic_val:
                        mapped = LICENSE_NAME_MAP.get(lic_val.lower(), lic_val)
                        expr_parts.append(mapped)
        elif isinstance(comp.get("license"), str):
            expr_parts.append(comp["license"].strip())

        expr = " AND ".join(expr_parts) if expr_parts else "NOASSERTION"
        comps.append(
            {
                "name": str(comp.get("name") or comp.get("bom-ref") or "unnamed-component"),
                "version": str(comp.get("version") or ""),
                "license_expression": expr,
                "purl": str(comp.get("purl") or ""),
            }
        )
    return "CycloneDX", spec_ver, comps


def _parse_sbom_input(payload: dict[str, Any]) -> tuple[str, str, list[dict[str, Any]]]:
    doc = payload.get("sbom") if isinstance(payload.get("sbom"), dict) else payload
    if "spdxVersion" in doc or "SPDXID" in doc:
        return _extract_components_from_spdx(doc)
    if str(doc.get("bomFormat", "")).strip().lower() == "cyclonedx" or (
        "components" in doc and "specVersion" in doc
    ):
        return _extract_components_from_cyclonedx(doc)

    # Shorthand list of components/packages
    raw = doc.get("components") or doc.get("packages")
    if isinstance(raw, list):
        comps: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            expr = str(
                item.get("license")
                or item.get("license_expression")
                or item.get("licenseConcluded")
                or item.get("licenseDeclared")
                or "NOASSERTION"
            )
            comps.append(
                {
                    "name": str(item.get("name") or "unnamed-component"),
                    "version": str(item.get("version") or item.get("versionInfo") or ""),
                    "license_expression": expr,
                }
            )
        return "GENERIC_SBOM", "1.0", comps

    raise ValueError("Unsupported SBOM format: provide SPDX 2.2/2.3 JSON or CycloneDX 1.4/1.5/1.6 JSON")


def run(payload: dict[str, Any], upgrade_live: bool = False) -> dict[str, Any]:
    """Execute CleanSBOM offline license-expression evaluation and M&A contagion gate."""
    if not isinstance(payload, dict):
        raise ValueError("CleanSBOM payload must be a JSON object")

    raw_ctx = str(payload.get("distribution_context") or "saas_network").strip().lower()
    dist_ctx = _VALID_DISTRIBUTION_CONTEXTS.get(raw_ctx)
    if not dist_ctx:
        raise ValueError(
            f"Invalid distribution_context {raw_ctx!r}. "
            "Allowed: saas_network, distributed_binary, internal_only."
        )

    sbom_format, spec_version, components = _parse_sbom_input(payload)

    risk_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "PERMISSIVE": 0,
        "UNKNOWN": 0,
    }
    verdict_rank = {"PASS": 0, "REVIEW_REQUIRED": 1, "MA_BLOCKER": 2}
    overall_verdict = "PASS"
    blocker_components: list[str] = []
    review_components: list[str] = []
    findings: list[dict[str, Any]] = []
    evaluated_components: list[dict[str, Any]] = []

    for comp in components:
        expr = comp["license_expression"]
        outcome = evaluate_license_expression(expr)
        risk_counts[outcome.tier] += 1
        comp_verdict = _verdict_for_component(outcome.tier, outcome.effective_licenses, dist_ctx)

        if verdict_rank[comp_verdict] > verdict_rank[overall_verdict]:
            overall_verdict = comp_verdict

        label = f"{comp['name']}@{comp['version']}" if comp["version"] else comp["name"]
        if comp_verdict == "MA_BLOCKER":
            blocker_components.append(label)
        elif comp_verdict == "REVIEW_REQUIRED":
            review_components.append(label)

        eval_row = {
            "name": comp["name"],
            "version": comp["version"],
            "raw_expression": expr,
            "effective_licenses": list(outcome.effective_licenses),
            "risk_tier": outcome.tier,
            "component_verdict": comp_verdict,
            "notes": list(outcome.notes),
        }
        evaluated_components.append(eval_row)

        if comp_verdict != "PASS" or outcome.notes:
            findings.append(
                {
                    "code": f"SBOM_{comp_verdict}",
                    "severity": outcome.tier if outcome.tier != "PERMISSIVE" else "INFO",
                    "component": label,
                    "raw_expression": expr,
                    "effective_licenses": list(outcome.effective_licenses),
                    "component_verdict": comp_verdict,
                    "distribution_context": dist_ctx,
                    "notes": list(outcome.notes),
                    "message": (
                        f"{label} ({expr}) -> risk={outcome.tier}, verdict={comp_verdict} "
                        f"under {dist_ctx}."
                    ),
                }
            )

    summary: dict[str, Any] = {
        "sbom_format": sbom_format,
        "spec_version": spec_version,
        "distribution_context": dist_ctx,
        "verdict": overall_verdict,
        "component_count": len(components),
        "risk_counts": risk_counts,
        "blocker_components": blocker_components,
        "review_components": review_components,
        "components": evaluated_components,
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
