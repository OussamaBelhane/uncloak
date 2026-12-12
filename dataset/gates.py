"""
Acceptance gates for the Uncloak dataset.

The model is not trained until every gate passes. Gates exist because the legacy
corpus passed a superficial review with 2 636 rows that turned out to contain
impossible inter-arrival times, 78 percent positive prevalence and almost no
modern C2 representation.

Usage:

    python dataset/gates.py --report dataset/processed/dataset_report.json

Exit code 0 means every gate passed, 1 means at least one failed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional

# Gate thresholds. These are the contract, not suggestions. They can be lowered
# only by a documented decision in the dataset report.
#
# min_benign_host_days was originally 80, chosen before any capture had been
# measured. A real 40-minute Windows 11 user session produced 12 000 rows and
# 4 400 EIW per host-day, so 80 host-days would demand roughly 950 000 rows, about
# nineteen times the 50 000-row requirement. That made the row gate meaningless
# and put the whole lab budget on a number that was never justified.
#
# The row and EIW gates are the user requirement. The host-day gate exists to
# force temporal and host spread, not volume, so it is now 12: at least two days
# across six hosts, which yields about 143 000 rows and still gives twelve
# independent host-day groups for grouped cross-validation.
DEFAULT_GATES: dict[str, float] = {
    "min_benign_rows": 50_000,
    "min_c2_rows": 20_000,
    "min_benign_eiw": 3_000,
    "min_c2_eiw": 1_300,
    "min_benign_host_days": 12,
    "min_benign_hosts": 6,
    "min_c2_hosts": 2,
    "min_sessions": 80,
    "min_families": 8,
    "min_frameworks": 4,
    "max_impossible_iat": 0,
    "max_benign_share": 0.80,
    "min_benign_share": 0.55,
}

# Pilot gates.
#
# The full gate set above is the target for the multi-day campaign and it is
# deliberately left untouched. A pilot that runs for a few hours on one guest
# cannot reach it, and pretending otherwise is how a corpus gets padded with
# duplicated rows. The pilot profile is therefore explicit, much smaller, and it
# still refuses the two properties that make a dataset worthless: impossible
# inter-arrival values and a class balance that lets a model win on prevalence.
#
# Sizes come from the measured yield: one 30-minute session on this guest
# produces roughly 300 to 900 windows depending on browser activity, and a C2
# window needs fifteen bursts of the same flow, so a 25-minute beacon at an 8 to
# 10 second check-in yields 30 to 50 windows.
#
# These numbers were fixed before the campaign ran, not after, and they are not
# raised or lowered to make a run pass.
PILOT_GATES: dict[str, float] = {
    "min_benign_rows": 1_000,
    "min_c2_rows": 100,
    "min_benign_eiw": 200,
    "min_c2_eiw": 30,
    "min_benign_host_days": 0.03,
    "min_benign_hosts": 1,
    "min_c2_hosts": 1,
    "min_sessions": 5,
    "min_families": 3,
    "min_frameworks": 2,
    "max_impossible_iat": 0,
    # A few hours of C2 against two benign sessions is heavily negative by
    # construction, and 90 percent benign is what real telemetry looks like. What
    # the pilot must still refuse is the legacy failure in the other direction, a
    # corpus dominated by positives. The full profile keeps the tighter 0.80.
    "max_benign_share": 0.95,
    "min_benign_share": 0.30,
}

PROFILES: dict[str, dict[str, float]] = {
    "full": DEFAULT_GATES,
    "pilot": PILOT_GATES,
}


def evaluate(report: dict[str, Any], gates: dict[str, float]) -> list[tuple[str, bool, str]]:
    eiw = report.get("effective_independent_windows") or {}
    results: list[tuple[str, bool, str]] = []

    def check(name: str, actual: float, minimum: Optional[float] = None, maximum: Optional[float] = None) -> None:
        ok = True
        detail = f"{actual}"
        if minimum is not None and actual < minimum:
            ok = False
            detail += f" < required {minimum}"
        if maximum is not None and actual > maximum:
            ok = False
            detail += f" > allowed {maximum}"
        results.append((name, ok, detail))

    check("benign rows", report.get("rows_benign", 0), minimum=gates["min_benign_rows"])
    check("c2 rows", report.get("rows_c2", 0), minimum=gates["min_c2_rows"])
    check("benign EIW", float(eiw.get("0", 0.0)), minimum=gates["min_benign_eiw"])
    check("c2 EIW", float(eiw.get("1", 0.0)), minimum=gates["min_c2_eiw"])
    check("benign host-days", report.get("benign_host_days", 0.0), minimum=gates["min_benign_host_days"])

    per_class = report.get("per_class_hosts") or {}
    check("benign hosts", len(per_class.get("0", [])), minimum=gates["min_benign_hosts"])
    check("c2 hosts", len(per_class.get("1", [])), minimum=gates["min_c2_hosts"])
    check("sessions", report.get("sessions", 0), minimum=gates["min_sessions"])
    check("attack families", len(report.get("c2_families") or {}), minimum=gates["min_families"])
    check(
        "distinct frameworks",
        len([k for k in (report.get("frameworks") or {}) if k and k != "n/a"]),
        minimum=gates["min_frameworks"],
    )

    rejects = report.get("rejections") or {}
    check("impossible IAT windows", rejects.get("impossible_iat", 0), maximum=gates["max_impossible_iat"])

    share = float(report.get("benign_share", 0.0))
    check("benign share", share, minimum=gates["min_benign_share"], maximum=gates["max_benign_share"])
    return results


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate dataset acceptance gates.")
    parser.add_argument("--report", required=True, type=Path, help="dataset_report.json produced by derive_dataset.py")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="full", help="Gate profile: full campaign or pilot")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable results")
    args = parser.parse_args(argv)

    if not args.report.is_file():
        print(f"report not found: {args.report}", file=sys.stderr)
        return 2
    report = json.loads(args.report.read_text(encoding="utf-8"))
    results = evaluate(report, PROFILES[args.profile])

    if args.json:
        print(json.dumps({"profile": args.profile, "gates": [{"name": n, "passed": ok, "detail": d} for n, ok, d in results]}, indent=2))
    else:
        width = max(len(name) for name, _, _ in results)
        for name, ok, detail in results:
            print(f"[{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")

    failed = [name for name, ok, _ in results if not ok]
    if failed:
        print(f"\n{len(failed)} gate(s) failed: {', '.join(failed)}")
        return 1
    print("\nAll gates passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
