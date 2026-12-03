"""Verify all 5 offline SaaS-killer utilities (stdlib-only, deterministic receipts, zero PII echo).

Run from repository root:
    python3 -E -s -B -W error examples/verify_all_5_killers.py
    python3 -E -s -B -W error examples/verify_all_5_killers.py --json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import killers  # noqa: E402
from killers import privacysbom  # noqa: E402

KILLER_SLUGS: tuple[str, ...] = (
    "dutyslice",
    "cleansbom",
    "clearscreen",
    "tariffguard",
    "privacysbom",
)


def _assert_zero_pii_echo() -> dict[str, Any]:
    """Verify PrivacySBOM never echoes raw PAN, CVV, SSN, email, IP, phone, DOB, or restricted ZIP."""
    raw_pan = "4532-0151-1283-0366"
    raw_pan_digits = "4532015112830366"
    raw_ssn = "123-45-6789"
    raw_email = "audit.subject@synthetic.invalid"
    raw_ip = "192.0.2.44"
    raw_phone = "555-867-5309"
    raw_dob = "1931-04-19"
    raw_zip = "03604"

    assert privacysbom.luhn_valid(raw_pan_digits), "Synthetic test PAN must pass Luhn check"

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
        ],
    }

    t0 = time.perf_counter()
    res = killers.run_killer("privacysbom", payload)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    serialized = json.dumps(res, sort_keys=True)

    for secret in (raw_pan, raw_pan_digits, raw_ssn, raw_email, raw_ip, raw_phone, raw_dob, raw_zip):
        assert secret not in serialized, f"Raw PII leaked into PrivacySBOM output: {secret}"

    assert res["summary"]["status"] == "CRITICAL_EXPOSURE", res["summary"]
    assert res["summary"]["pci_dss_redline"]["redline_triggered"] is True
    return {
        "passed": True,
        "elapsed_ms": elapsed_ms,
        "findings_count": len(res["findings"]),
        "sha256_receipt": res["sha256_receipt"],
    }


def run_verification(iterations: int = 5) -> dict[str, Any]:
    """Run all 5 killers, measure latency, verify SHA-256 receipt parity and zero PII echo."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")

    results: list[dict[str, Any]] = []
    for slug in KILLER_SLUGS:
        sample_path = REPO_ROOT / "killers" / slug / "sample_input.json"
        payload = json.loads(sample_path.read_text(encoding="utf-8"))

        timings_ms: list[float] = []
        outputs: list[dict[str, Any]] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            out = killers.run_killer(slug, payload, upgrade_live=False)
            timings_ms.append((time.perf_counter() - t0) * 1000.0)
            outputs.append(out)

        live_out = killers.run_killer(slug, payload, upgrade_live=True)

        first = outputs[0]
        receipt = first["sha256_receipt"]
        inputs_hash = first["deterministic_inputs_hash"]

        assert isinstance(receipt, str) and len(receipt) == 64, f"{slug}: invalid sha256_receipt"
        assert all(o["sha256_receipt"] == receipt for o in outputs), f"{slug}: non-deterministic receipt across runs"
        assert all(o["deterministic_inputs_hash"] == inputs_hash for o in outputs), f"{slug}: non-deterministic input hash"
        assert live_out["sha256_receipt"] == receipt, f"{slug}: --upgrade-live altered deterministic receipt"
        assert first.get("upl_disclaimer"), f"{slug}: missing upl_disclaimer"
        assert str(first.get("independent_alternative_notice", "")).startswith(
            "Independent alternative; not affiliated with or endorsed by "
        ), f"{slug}: missing independent_alternative_notice"

        if slug == "privacysbom":
            sample_serialized = json.dumps(first, sort_keys=True)
            for sample_pii in ("alice.smith@example.org", "MRN-88412", "82101"):
                assert sample_pii not in sample_serialized, f"Sample PII leaked: {sample_pii}"

        results.append({
            "slug": slug,
            "tool": first["tool"],
            "incumbent": killers.REGISTRY[slug]["incumbent"],
            "first_run_ms": round(timings_ms[0], 3),
            "mean_ms": round(sum(timings_ms) / len(timings_ms), 3),
            "min_ms": round(min(timings_ms), 3),
            "max_ms": round(max(timings_ms), 3),
            "findings_count": len(first["findings"]),
            "sha256_receipt": receipt,
            "receipt_parity": True,
        })

    pii_probe = _assert_zero_pii_echo()
    total_mean_ms = round(sum(r["mean_ms"] for r in results), 3)

    return {
        "passed": True,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "iterations_per_killer": iterations,
        "total_mean_ms": total_mean_ms,
        "killers": results,
        "privacysbom_zero_pii_redline_probe": pii_probe,
        "upl_disclaimer": killers.UPL_DISCLAIMER,
        "independent_alternative_notice": (
            "Independent alternative; not affiliated with or endorsed by "
            "Zonos, FOSSA, Castellum.AI, Avalara Cross-Border, or OneTrust Data Mapping."
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify all 5 offline Quark-Protocol SaaS killers.")
    parser.add_argument("--iterations", type=int, default=5, help="Iterations per killer for ms latency stats.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    report = run_verification(iterations=args.iterations)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Quark-Protocol 5-Killer Verification PASS (Python {report['python_version']}, "
            f"iterations={report['iterations_per_killer']}, total_mean={report['total_mean_ms']} ms)"
        )
        for item in report["killers"]:
            print(
                f"  [PASS] {item['slug']:<12} vs {item['incumbent']:<22} "
                f"mean={item['mean_ms']:>6.3f} ms  receipt={item['sha256_receipt'][:16]}..."
            )
        print(
            f"  [PASS] privacysbom zero-PII redline probe: "
            f"{report['privacysbom_zero_pii_redline_probe']['elapsed_ms']:.3f} ms"
        )
        print("  Notice: Not legal/tax/broker advice; independent alternative.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
