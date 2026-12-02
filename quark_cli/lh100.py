"""LH-100 Anti-Second-Gen-Glue & Constitutional PR Gate for Quark-Protocol (QXP/1.0)."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
import time
import warnings
from pathlib import Path
from typing import Any

from quark_cli.config import load_spec_json, resolve_repo_root

ALLOWED_TDA_TOP_LEVEL_KEYS: frozenset[str] = frozenset({
    "schema_version",
    "tda_id",
    "name",
    "generation",
    "v2_op",
    "mq_anchors",
    "reference_build_cost_usd",
    "maturity_tier",
    "pillar_dependencies",
    "static_parameters",
    "official_portals",
    "statutory_wait_clocks_days",
    "hard_interlocks",
    "non_insurable_disclosures",
    "royalty_split",
    "upl_disclaimer",
    "independent_alternative_notice",
    "provenance",
})

ALLOWED_GENERATIONS: frozenset[str] = frozenset({"Gen 0", "Gen 1", "Gen 2", "Gen 3"})
V2_OP_RE = re.compile(r"^V2-OP-(0[1-9]|1[0-9]|2[0-4])$")
MQ_ANCHOR_RE = re.compile(r"^MQ-(0[1-9]|1[0-6])$")

DEFAULT_FORBIDDEN_GLUE_KEYS: frozenset[str] = frozenset({
    "code",
    "script",
    "python",
    "exec",
    "eval",
    "state_machine",
    "transitions",
    "branch_logic",
    "private_settlement",
    "bypass_pillar",
    "override_mq",
    "workflow_steps",
    "shell",
    "sql",
    "lambda",
    "handler",
})

# Construct path prefixes and secret regexes via concatenation so hygiene scans stay clean.
MAC_USER_PREFIX = "/" + "Users/"
LINUX_HOME_PREFIX = "/" + "home/"
WIN_USER_BACKSLASH = "C:\\" + "Users\\"
WIN_USER_SLASH = "C:/" + "Users/"
URL_HOST_HOME_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?(?=" + "/" + "home/)")


def _build_secret_patterns() -> list[tuple[str, re.Pattern[str]]]:
    return [
        ("github_classic_token", re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9_]{12,}")),
        ("github_fine_pat", re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}")),
        ("stripe_or_secret_key", re.compile(r"\b" + "s" + r"k_(?:live|test)_[A-Za-z0-9]{10,}")),
        ("restricted_key", re.compile(r"\b" + "r" + r"k_(?:live|test)_[A-Za-z0-9]{10,}")),
        ("publishable_live_key", re.compile(r"\b" + "p" + r"k_live_[A-Za-z0-9]{10,}")),
        ("bazaar_key", re.compile(r"\b" + "s" + r"k2_[A-Za-z0-9_-]{10,}")),
        (
            "prefixed_api_key",
            re.compile(r"(?<![A-Za-z0-9_-])" + "s" + r"k-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}"),
        ),
        ("aws_access_key", re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b")),
        ("aws_session_key", re.compile(r"\b" + "AS" + r"IA[0-9A-Z]{16}\b")),
        ("google_api_key", re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{35}\b")),
        ("slack_token", re.compile(r"\b" + "xo" + r"[abprs]-[0-9A-Za-z-]{10,}")),
        ("hf_token", re.compile(r"\b" + "h" + r"f_[A-Za-z0-9]{20,}")),
        ("groq_token", re.compile(r"\b" + "gs" + r"k_[A-Za-z0-9]{20,}")),
        ("npm_token", re.compile(r"\b" + "np" + r"m_[A-Za-z0-9]{20,}")),
        ("pypi_token", re.compile(r"\b" + "py" + r"pi-AgEI[A-Za-z0-9_-]{20,}")),
        (
            "pem_private_key",
            re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?" + "PRIVATE KEY-----"),
        ),
        (
            "jwt_token",
            re.compile(r"\b" + "ey" + r"J[A-Za-z0-9_-]{10,}\." + "ey" + r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        ),
        (
            "bearer_auth_header",
            re.compile(r"(?i)" + "autho" + r"rization\s*:\s*bearer\s+[A-Za-z0-9._-]{16,}"),
        ),
        (
            "cookie_header_value",
            re.compile(
                r"(?i)(?:set-" + "cook" + r"ie|cook" + r"ie)\s*:\s*[^;\r\n]{0,80}"
                r"(?:session|token|auth|sid|cf_clearance|jwt)=[^;\s]{8,}"
            ),
        ),
        ("basic_auth_url", re.compile(r"https?://[^/\s:@]+:[^/\s:@]{4,}@[A-Za-z0-9.-]+")),
    ]


SECRET_PATTERNS = _build_secret_patterns()

CODE_REGEX_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("python_def", re.compile(r"\bdef\s+[A-Za-z_]\w*\s*\(")),
    ("python_class", re.compile(r"\bclass\s+[A-Za-z_]\w*\s*(?:\(|:|\{)")),
    (
        "python_import_stmt",
        re.compile(
            r"(?:^|[;\n])\s*(?:from\s+[A-Za-z_][\w.]*\s+)?import\s+"
            r"(?:os|sys|subprocess|json|re|shutil|pathlib|urllib|http|socket|ctypes|pickle|marshal|importlib)\b"
        ),
    ),
    (
        "python_import_inline",
        re.compile(
            r"\bimport\s+(?:os|sys|subprocess|shutil|socket|ctypes|pickle|marshal|importlib)\b"
        ),
    ),
    ("python_from_import", re.compile(r"(?:^|[;\n])\s*from\s+[A-Za-z_][\w.]*\s+import\s+[A-Za-z_*]")),
    ("call_eval", re.compile(r"\beval\s*\(")),
    ("call_exec", re.compile(r"\bexec\s*\(")),
    ("python_lambda", re.compile(r"\blambda\s+[A-Za-z_*][\w,\s*=*]*:")),
    ("python_subprocess", re.compile(r"\bsubprocess\b")),
    ("python_os_system", re.compile(r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b")),
    ("js_function", re.compile(r"\bfunction\s*[A-Za-z_$]*\s*\(")),
    ("js_arrow", re.compile(r"=>\s*\{")),
    ("shell_shebang", re.compile(r"#!\s*/(?:usr/)?bin/(?:env\s+)?(?:sh|bash|zsh|python)")),
    ("shell_command_sub", re.compile(r"\$\([^)]+\)")),
]

DANGEROUS_AST_CALLS: frozenset[str] = frozenset({
    "eval",
    "exec",
    "compile",
    "__import__",
    "system",
    "popen",
    "Popen",
})

RETIRED_2026_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("retired_irs_fire", re.compile(r"(?i)(?:\birs\s+fire\b|\bfire\.irs\.gov\b)")),
    ("retired_lemon_squeezy", re.compile(r"(?i)(?:\blemon\s*squeezy\b|\blemonsqueezy\.com\b)")),
    ("retired_mercury_treasury", re.compile(r"(?i)\bmercury\s+treasury\b")),
    ("retired_section_321", re.compile(r"(?i)(?:\bsection\s+321\b|§\s*321\b)")),
    ("retired_19_cfr_177_9", re.compile(r"(?i)\b19\s+cfr\s+177\.9\b")),
    (
        "retired_5106_po_box",
        re.compile(
            r"(?i)(?:form\s*5106[^.\n]{0,80}(?:po\s*box|p\.o\.\s*box|broker\s+address\s+substitut)"
            r"|(?:po\s*box|p\.o\.\s*box|broker\s+address\s+substitut)[^.\n]{0,80}form\s*5106)"
        ),
    ),
    ("forbidden_residential_ruo", re.compile(r"(?i)(?:\bresidential\s+ruo\b|\bhome\s+ruo\b|\bruo\s+(?:at|in)\s+home\b)")),
    (
        "forbidden_office_lithium_lfp",
        re.compile(r"(?i)(?:\boffice\s+lithium\b|\blithium\s+battery\s+(?:storage|grinding)\b|\bunprepaid\s+lfp\b)"),
    ),
    ("forbidden_fake_1099", re.compile(r"(?i)(?:\bfake\s+1099\b|\b1099\s+(?:teleop|apprentice)\b|\bdisguised\s+1099\b)")),
    (
        "forbidden_ntn_sms_otp",
        re.compile(r"(?i)(?:\bntn\s+(?:sms|otp)\b|\b3gpp\s+ntn[^.\n]{0,40}(?:sms|otp)\b)"),
    ),
    ("forbidden_food_chemical_tracers", re.compile(r"(?i)\bfood\s+chemical\s+tracers?\b")),
    (
        "forbidden_170_commercial_deduction",
        re.compile(r"(?i)(?:(?:irc\s*)?(?:§\s*170|section\s+170)\s+(?:commercial\s+deduction|quid[- ]pro[- ]quo))"),
    ),
    (
        "forbidden_third_party_custody",
        re.compile(r"(?i)(?:\bsecond[- ]clearing\b|\bthird[- ]party\s+(?:platform\s+)?custody\b)"),
    ),
    (
        "forbidden_waive_or_override",
        re.compile(r"(?i)(?:\bwaiv(?:e|ing)\s+v2-op-(?:05|09|14)\b|\boverrid(?:e|ing)\s+mq-(?:0[1-9]|1[0-6])\b)"),
    ),
]


def _canonical_digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _load_schema_keys(repo_root: Path) -> frozenset[str]:
    schema = load_spec_json("tda_schema.json", repo_root)
    props = schema.get("properties")
    if isinstance(props, dict) and props:
        return frozenset(str(k) for k in props.keys())
    return ALLOWED_TDA_TOP_LEVEL_KEYS


def _load_forbidden_glue_keys(repo_root: Path) -> frozenset[str]:
    bl = load_spec_json("retired_2026_blacklist.json", repo_root)
    keys = set(DEFAULT_FORBIDDEN_GLUE_KEYS)
    for field in ("forbidden_code_and_glue_keys", "forbidden_code_glue_keys", "forbidden_glue_keys", "banned_keys"):
        extra = bl.get(field)
        if isinstance(extra, list):
            for item in extra:
                if isinstance(item, str) and item.strip():
                    keys.add(item.strip().lower())
    return frozenset(keys)


def _load_blacklist_patterns(repo_root: Path) -> tuple[list[tuple[str, re.Pattern[str]]], list[tuple[str, re.Pattern[str]]]]:
    """Load retired portal/citation patterns (always blocked) and forbidden-practice patterns."""
    bl = load_spec_json("retired_2026_blacklist.json", repo_root)
    retired_patterns: list[tuple[str, re.Pattern[str]]] = []
    forbidden_patterns: list[tuple[str, re.Pattern[str]]] = []

    raw_retired = bl.get("retired_2026_portals_and_terms")
    if isinstance(raw_retired, list):
        for item in raw_retired:
            if not isinstance(item, dict):
                continue
            item_id = str(item.get("id") or item.get("term") or "retired_term")
            for pat in item.get("match_patterns", []):
                if isinstance(pat, str) and pat.strip():
                    try:
                        retired_patterns.append((item_id, re.compile(pat, re.IGNORECASE)))
                    except re.error:
                        continue

    raw_forbidden = bl.get("forbidden_patterns")
    if isinstance(raw_forbidden, list):
        for item in raw_forbidden:
            if not isinstance(item, dict):
                continue
            item_id = str(item.get("id") or item.get("name") or "forbidden_pattern")
            for pat in item.get("match_patterns", []):
                if isinstance(pat, str) and pat.strip():
                    try:
                        forbidden_patterns.append((item_id, re.compile(pat, re.IGNORECASE)))
                    except re.error:
                        continue

    if not retired_patterns:
        retired_patterns = list(RETIRED_2026_PATTERNS[:6])
    if not forbidden_patterns:
        forbidden_patterns = list(RETIRED_2026_PATTERNS[6:])
    return retired_patterns, forbidden_patterns


PROHIBITION_CONTEXT_RE = re.compile(
    r"(?i)(?:(?<!\d)\$0\b|\b(?:non-insurable|prohibit(?:ed|s)?|forbid(?:den|s)?|never|zero|reject(?:ed|s)?|"
    r"block(?:ed|s)?|ban(?:ned)?|illegal|unlicensed|incur\b|penalt(?:y|ies)|must\s+not|disallowed|0\s+kg|0\s+usd)\b)"
)
ACTIVATION_CONTEXT_RE = re.compile(
    r"(?i)\b(?:enable(?:d)?|allow(?:ed)?|permit(?:ted)?|opt[- ]in|activate(?:d)?|active\s+use)\b"
)


def _is_prohibition_disclosure(path: str, text: str) -> bool:
    """Return True only when text inside interlocks/disclosures states a ban or non-insurable warning."""
    if not (
        path.startswith("$.hard_interlocks")
        or path.startswith("$.non_insurable_disclosures")
        or path.startswith("$.static_parameters")
    ):
        return False
    return bool(PROHIBITION_CONTEXT_RE.search(text)) and not bool(ACTIVATION_CONTEXT_RE.search(text))


def _iter_strings_and_keys(value: Any, path: str = "$") -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Return (dict_keys_with_paths, strings_with_paths) recursively."""
    keys_found: list[tuple[str, str]] = []
    strings_found: list[tuple[str, str]] = []

    if isinstance(value, dict):
        for k, v in value.items():
            key_str = str(k)
            child_path = f"{path}.{key_str}"
            keys_found.append((child_path, key_str))
            sub_k, sub_s = _iter_strings_and_keys(v, child_path)
            keys_found.extend(sub_k)
            strings_found.extend(sub_s)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            child_path = f"{path}[{idx}]"
            sub_k, sub_s = _iter_strings_and_keys(item, child_path)
            keys_found.extend(sub_k)
            strings_found.extend(sub_s)
    elif isinstance(value, str):
        strings_found.append((path, value))

    return keys_found, strings_found


def _scan_string_for_code(text: str) -> str | None:
    """Detect embedded Python/JS/shell code using both regex and Python AST parsing."""
    for label, pattern in CODE_REGEX_PATTERNS:
        if pattern.search(text):
            return f"matched code pattern '{label}'"

    stripped = text.strip()
    if not stripped:
        return None

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        try:
            tree = ast.parse(stripped)
        except (SyntaxError, ValueError, TypeError):
            return None

    for node in ast.walk(tree):
        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Lambda,
                ast.ImportFrom,
                ast.Try,
                ast.With,
                ast.AsyncWith,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.If,
                ast.Assign,
                ast.AugAssign,
                ast.AnnAssign,
            ),
        ):
            return f"parsed executable Python AST node '{type(node).__name__}'"
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_mod = alias.name.split(".")[0]
                if (
                    top_mod in sys.stdlib_module_names
                    or top_mod in sys.builtin_module_names
                    or "." in alias.name
                    or alias.asname is not None
                    or len(node.names) > 1
                    or len(tree.body) > 1
                    or ";" in stripped
                    or "\n" in stripped
                ):
                    return f"parsed Python import statement '{alias.name}'"
        if isinstance(node, ast.Call):
            callee = node.func
            if isinstance(callee, ast.Name) and callee.id in DANGEROUS_AST_CALLS:
                return f"parsed dangerous call '{callee.id}()'"
            if isinstance(callee, ast.Attribute) and callee.attr in {"system", "popen", "Popen", "eval", "exec"}:
                return f"parsed dangerous method call '.{callee.attr}()'"
    return None


def scan_text_for_secrets_and_paths(text: str, source_name: str, path: str = "$") -> list[dict[str, str]]:
    """Scan a string for leaked secret tokens or local filesystem home paths."""
    violations: list[dict[str, str]] = []
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            violations.append({
                "file": source_name,
                "rule": "leaked_secret",
                "path": path,
                "message": f"Matched secret/token pattern '{label}'",
            })

    if MAC_USER_PREFIX in text:
        violations.append({
            "file": source_name,
            "rule": "leaked_user_path",
            "path": path,
            "message": "Contains local macOS user home path prefix",
        })
    if WIN_USER_BACKSLASH in text or WIN_USER_SLASH in text:
        violations.append({
            "file": source_name,
            "rule": "leaked_user_path",
            "path": path,
            "message": "Contains local Windows user home path prefix",
        })
    stripped_url_home = URL_HOST_HOME_RE.sub("", text)
    if LINUX_HOME_PREFIX in stripped_url_home:
        violations.append({
            "file": source_name,
            "rule": "leaked_user_path",
            "path": path,
            "message": "Contains local Linux user home path prefix",
        })
    return violations


def validate_tda_data(
    data: Any,
    source_name: str = "<memory>",
    *,
    repo_root: Path | str | None = None,
    raw_text: str | None = None,
) -> list[dict[str, str]]:
    """Validate one parsed TDA JSON object against QXP/1.0 schema and LH-100 rules."""
    root = resolve_repo_root(repo_root)
    allowed_keys = _load_schema_keys(root)
    forbidden_glue_keys = _load_forbidden_glue_keys(root)
    retired_patterns, forbidden_patterns = _load_blacklist_patterns(root)

    violations: list[dict[str, str]] = []

    def add_violation(rule: str, path: str, message: str) -> None:
        violations.append({
            "file": source_name,
            "rule": rule,
            "path": path,
            "message": message,
        })

    if raw_text is not None:
        violations.extend(scan_text_for_secrets_and_paths(raw_text, source_name, "$raw"))

    if not isinstance(data, dict):
        add_violation("invalid_type", "$", "TDA root must be a JSON object")
        return violations

    top_keys = set(data.keys())
    extra_keys = sorted(top_keys - allowed_keys)
    missing_keys = sorted(allowed_keys - top_keys)
    for k in extra_keys:
        rule = "forbidden_glue_key" if k.lower() in forbidden_glue_keys else "disallowed_top_level_key"
        add_violation(rule, f"$.{k}", f"Top-level key '{k}' is outside the 18-key TDA whitelist")
    for k in missing_keys:
        add_violation("missing_required_key", f"$.{k}", f"Missing required top-level key '{k}'")

    if data.get("schema_version") != "qxp-tda/1.0":
        add_violation("invalid_schema_version", "$.schema_version", "schema_version must equal 'qxp-tda/1.0'")

    tda_id = data.get("tda_id")
    if not isinstance(tda_id, str) or not tda_id.strip():
        add_violation("invalid_tda_id", "$.tda_id", "tda_id must be a non-empty string")

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        add_violation("invalid_name", "$.name", "name must be a non-empty string")

    generation = data.get("generation")
    if generation not in ALLOWED_GENERATIONS:
        add_violation("invalid_generation", "$.generation", f"generation must be one of {sorted(ALLOWED_GENERATIONS)}")

    v2_op = data.get("v2_op")
    if not isinstance(v2_op, str) or not V2_OP_RE.match(v2_op):
        add_violation("invalid_v2_op", "$.v2_op", "v2_op must match V2-OP-01..V2-OP-24")

    mq_anchors = data.get("mq_anchors")
    if not isinstance(mq_anchors, list) or not mq_anchors:
        add_violation("invalid_mq_anchors", "$.mq_anchors", "mq_anchors must be a non-empty list of MQ-01..MQ-16")
    else:
        for idx, anchor in enumerate(mq_anchors):
            if not isinstance(anchor, str) or not MQ_ANCHOR_RE.match(anchor):
                add_violation("invalid_mq_anchor", f"$.mq_anchors[{idx}]", f"Invalid MQ anchor: {anchor!r}")

    cost = data.get("reference_build_cost_usd")
    if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost <= 0:
        add_violation(
            "invalid_reference_build_cost",
            "$.reference_build_cost_usd",
            "reference_build_cost_usd must be a positive number",
        )

    pillars = data.get("pillar_dependencies")
    if not isinstance(pillars, dict):
        add_violation("invalid_pillar_dependencies", "$.pillar_dependencies", "pillar_dependencies must be an object")
    else:
        if pillars.get("waivable") is not False:
            add_violation("waived_pillar", "$.pillar_dependencies.waivable", "pillar_dependencies.waivable must be false")
        for pillar_key in ("v2_op_05_zero_custody", "v2_op_09_readonly_hardware", "v2_op_14_escrow_lockbox"):
            if pillars.get(pillar_key) is not True:
                add_violation(
                    "missing_or_disabled_pillar",
                    f"$.pillar_dependencies.{pillar_key}",
                    f"Unwaivable pillar '{pillar_key}' must equal boolean true",
                )

    royalty = data.get("royalty_split")
    if not isinstance(royalty, dict):
        add_violation("invalid_royalty_split", "$.royalty_split", "royalty_split must be an object")
    else:
        share = royalty.get("maintainer_share_pct")
        if isinstance(share, bool) or share != 20:
            add_violation(
                "invalid_royalty_share",
                "$.royalty_split.maintainer_share_pct",
                "royalty_split.maintainer_share_pct must equal 20",
            )
        custody = royalty.get("platform_fund_custody_usd")
        if isinstance(custody, bool) or custody != 0:
            add_violation(
                "nonzero_platform_custody",
                "$.royalty_split.platform_fund_custody_usd",
                "royalty_split.platform_fund_custody_usd must equal 0",
            )
        if royalty.get("protocol") != "M-RCP-07":
            add_violation(
                "invalid_royalty_protocol",
                "$.royalty_split.protocol",
                "royalty_split.protocol must equal 'M-RCP-07'",
            )
        if royalty.get("settlement_rail") != "bank_as_record_fbo_mor_x402_source_split":
            add_violation(
                "invalid_settlement_rail",
                "$.royalty_split.settlement_rail",
                "royalty_split.settlement_rail must equal 'bank_as_record_fbo_mor_x402_source_split'",
            )

    portals = data.get("official_portals")
    if not isinstance(portals, list) or not portals:
        add_violation("invalid_official_portals", "$.official_portals", "official_portals must be a non-empty array")
    else:
        for idx, portal in enumerate(portals):
            if not isinstance(portal, dict):
                add_violation("invalid_official_portal", f"$.official_portals[{idx}]", "Each portal must be an object")
                continue
            url = portal.get("url")
            if not isinstance(url, str) or not url.startswith("https://"):
                add_violation("invalid_portal_url", f"$.official_portals[{idx}].url", "Portal url must use https://")

    static_params = data.get("static_parameters")
    if isinstance(static_params, dict):
        for param_key, param_val in static_params.items():
            low_k = str(param_key).lower()
            is_negative_guard_key = any(
                safe in low_k for safe in ("stripped", "prohibited", "forbidden", "blocked", "disabled", "banned")
            )
            if (
                param_val is True
                and not is_negative_guard_key
                and any(
                    bad in low_k
                    for bad in ("residential_ruo", "office_lithium", "unprepaid_lfp", "fake_1099", "ntn_sms", "second_clearing")
                )
            ):
                add_violation(
                    "forbidden_boolean_flag",
                    f"$.static_parameters.{param_key}",
                    f"Dangerous static parameter '{param_key}' enabled",
                )

    upl = data.get("upl_disclaimer")
    if not isinstance(upl, str) or len(upl.strip()) < 24:
        add_violation("missing_upl_disclaimer", "$.upl_disclaimer", "upl_disclaimer must be a non-empty string (>=24 chars)")

    indep = data.get("independent_alternative_notice")
    if not isinstance(indep, str) or len(indep.strip()) < 24:
        add_violation(
            "missing_independent_alternative_notice",
            "$.independent_alternative_notice",
            "independent_alternative_notice must be a non-empty string (>=24 chars)",
        )

    all_keys, all_strings = _iter_strings_and_keys(data)
    for key_path, key_name in all_keys:
        if key_name.lower() in forbidden_glue_keys and key_path != f"$.{key_name}":
            add_violation("forbidden_glue_key", key_path, f"Forbidden executable/glue key '{key_name}'")

    for str_path, text in all_strings:
        code_reason = _scan_string_for_code(text)
        if code_reason:
            add_violation("embedded_executable_code", str_path, f"Blocked code/script content: {code_reason}")

        for bl_label, bl_regex in retired_patterns:
            if bl_regex.search(text):
                if bl_label == "RET-2026-06" and _is_prohibition_disclosure(str_path, text):
                    continue
                add_violation("retired_2026_blacklist", str_path, f"Matched retired 2026 portal/term '{bl_label}'")

        for fb_label, fb_regex in forbidden_patterns:
            if fb_regex.search(text) and not _is_prohibition_disclosure(str_path, text):
                add_violation("forbidden_2026_pattern", str_path, f"Matched forbidden practice '{fb_label}'")

        if raw_text is None:
            violations.extend(scan_text_for_secrets_and_paths(text, source_name, str_path))

    return violations


def run_lh100(target: str | Path, *, repo_root: Path | str | None = None) -> dict[str, Any]:
    """Run LH-100 gate on a TDA JSON file or directory of TDA JSON files."""
    start = time.monotonic()
    root = resolve_repo_root(repo_root)
    target_path = Path(target)
    if not target_path.is_absolute():
        candidate = (Path.cwd() / target_path).resolve()
        if candidate.exists():
            target_path = candidate
        else:
            target_path = (root / target_path).resolve()

    violations: list[dict[str, str]] = []
    files_to_check: list[Path] = []

    if not target_path.exists():
        violations.append({
            "file": str(target),
            "rule": "missing_target",
            "path": "$",
            "message": f"Target path does not exist: {target}",
        })
    elif target_path.is_file():
        files_to_check = [target_path]
    elif target_path.is_dir():
        files_to_check = sorted(p for p in target_path.rglob("*.json") if p.is_file())
        if not files_to_check:
            violations.append({
                "file": str(target),
                "rule": "empty_target_dir",
                "path": "$",
                "message": "No JSON files found under target directory",
            })

    file_digests: list[dict[str, str]] = []
    for json_path in files_to_check:
        try:
            display_name = json_path.relative_to(root).as_posix()
        except ValueError:
            display_name = json_path.name

        try:
            raw_text = json_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            violations.append({
                "file": display_name,
                "rule": "read_error",
                "path": "$",
                "message": f"Unable to read UTF-8 file: {exc}",
            })
            continue

        file_digests.append({
            "file": display_name,
            "sha256": hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        })

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            violations.append({
                "file": display_name,
                "rule": "invalid_json",
                "path": "$",
                "message": f"Invalid JSON: {exc}",
            })
            continue

        violations.extend(
            validate_tda_data(
                parsed,
                source_name=display_name,
                repo_root=root,
                raw_text=raw_text,
            )
        )

    passed = len(violations) == 0
    elapsed_ms = int(round((time.monotonic() - start) * 1000))
    deterministic_core = {
        "passed": passed,
        "checked_files": len(files_to_check),
        "file_digests": file_digests,
        "violations": violations,
    }
    return {
        "passed": passed,
        "checked_files": len(files_to_check),
        "violations": violations,
        "elapsed_ms": elapsed_ms,
        "sha256_receipt": _canonical_digest(deterministic_core),
    }
