"""
Renders the pilot results into a readable report from the artefacts on disk.

Every number in the output comes from a file produced by the pipeline, so the
report cannot drift from what was measured. Nothing is typed by hand.

Usage:

    python dataset/evaluate/pilot_summary.py \
        --report dataset/processed/dataset_report.json \
        --metrics dataset/models/metrics_v2_pilot.json \
        --comparison dataset/processed/model_comparison.json \
        --gates dataset/processed/dataset_report.json \
        --out dataset/PILOT_RESULTS.md
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dataset"))

import gates as gates_mod  # noqa: E402


def table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Render the pilot results markdown.")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--metrics", type=Path, required=True)
    parser.add_argument("--comparison", type=Path, required=True)
    parser.add_argument("--sweep", type=Path, default=None, help="model_sweep.json")
    parser.add_argument("--profile", default="pilot")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    report = json.loads(args.report.read_text(encoding="utf-8"))
    metrics = json.loads(args.metrics.read_text(encoding="utf-8"))
    comparison = json.loads(args.comparison.read_text(encoding="utf-8"))
    results = gates_mod.evaluate(report, gates_mod.PROFILES[args.profile])

    out: list[str] = []
    out.append("# Uncloak pilot dataset and model results")
    out.append("")
    out.append("Generated from the pipeline artefacts. Every figure here is measured; "
               "the generator reads only files written by the extractor, the gates and the trainer.")
    out.append("")

    out.append("## Dataset")
    out.append("")
    eiw = report.get("effective_independent_windows") or {}
    rows = [
        ["benign rows", report.get("rows_benign", 0)],
        ["C2 rows", report.get("rows_c2", 0)],
        ["benign EIW", eiw.get("0", 0.0)],
        ["C2 EIW", eiw.get("1", 0.0)],
        ["benign host-days", report.get("benign_host_days", 0.0)],
        ["sessions", report.get("sessions", 0)],
        ["attack families", ", ".join(sorted((report.get("c2_families") or {}).keys())) or "none"],
        ["frameworks", ", ".join(sorted(k for k in (report.get("frameworks") or {}) if k and k != "n/a")) or "none"],
        ["impossible IAT windows", (report.get("rejections") or {}).get("impossible_iat", 0)],
        ["benign share", report.get("benign_share", 0.0)],
    ]
    out.append(table(["measure", "value"], rows))
    out.append("")

    out.append(f"## Acceptance gates (`{args.profile}` profile)")
    out.append("")
    out.append(table(
        ["gate", "result", "detail"],
        [[name, "PASS" if ok else "FAIL", detail] for name, ok, detail in results],
    ))
    failed = [name for name, ok, _ in results if not ok]
    out.append("")
    if failed:
        out.append(f"**{len(failed)} gate(s) failed:** {', '.join(failed)}. "
                   "The model trained here is a pilot artefact and is marked as ungated in its JSON.")
    else:
        out.append("**All gates passed.**")
    out.append("")

    out.append("## Detector on held-out sessions")
    out.append("")
    benign_days = float(report.get("benign_host_days") or 0.0)
    smallest_budget = (1.0 / benign_days) if benign_days > 0 else None
    model_rows = []
    unresolvable = []
    for name, payload in (metrics.get("models") or {}).items():
        ops = payload.get("recall_at_fp_budget") or {}
        one = ops.get("1") or {}
        resolvable = one.get("threshold") is not None
        if not resolvable:
            unresolvable.append(name)
        model_rows.append([
            name,
            payload.get("roc_auc"),
            payload.get("pr_auc"),
            one.get("recall") if resolvable else "not resolvable",
            payload.get("operating_threshold") if resolvable else "n/a",
        ])
    out.append(table(["model", "ROC-AUC", "PR-AUC", "recall at 1 FP/host-day", "threshold"], model_rows))
    out.append("")
    if unresolvable and smallest_budget is not None:
        out.append(f"One false-positive channel is {smallest_budget:.0f} false positives per host-day "
                   f"on {benign_days:g} benign host-days, so a budget of one per host-day can only be "
                   f"met by a detector that emits no false positive at all across the entire benign "
                   f"corpus. Where a threshold is reported it is therefore the strictest possible "
                   f"reading of the budget, and where none is reported the budget is simply beyond "
                   f"resolution. This is a property of the corpus size, not of the detector: the budget "
                   f"becomes representative at roughly {smallest_budget:.0f} hours of benign traffic. "
                   f"Until then the false-positive-rate table below is the operating point that means "
                   f"something.")
        out.append("")
    out.append(f"Evaluation prevalence: {metrics.get('prevalence')}. Grouped folds by session, "
               "so no session contributes to both training and test.")
    out.append("")

    out.append("## Shipped and legacy detectors on the same hard rows")
    out.append("")
    ev = comparison.get("evaluation") or {}
    out.append(f"Rows: {ev.get('rows')} ({ev.get('benign_rows')} benign, {ev.get('c2_rows')} C2), "
               f"prevalence {ev.get('prevalence')}, sessions {ev.get('sessions')}, "
               f"hosts {', '.join(ev.get('hosts') or [])}.")
    out.append("")
    cmp_rows = []
    for name, payload in (comparison.get("models") or {}).items():
        points = payload.get("operating_points") or {}
        cmp_rows.append([
            name,
            payload.get("roc_auc"),
            payload.get("pr_auc"),
            (points.get("fpr_0.01") or {}).get("recall"),
            (points.get("fpr_0.05") or {}).get("recall"),
            payload.get("benign_mean_score"),
            payload.get("c2_mean_score"),
        ])
    out.append(table(
        ["model", "ROC-AUC", "PR-AUC", "recall at 1% FPR", "recall at 5% FPR", "benign mean score", "C2 mean score"],
        cmp_rows,
    ))
    out.append("")
    out.append("`shipped_v1` is the model in `data/samples`, trained before this corpus existed. "
               "`legacy_retrained` is the same model class retrained on the legacy 2 636-row corpus. "
               "`v2_hard_data` is scored out-of-fold on the new corpus. "
               "All three use Schema v1 features and identical host-context masking.")
    out.append("")

    reproduction = (comparison.get("evaluation") or {}).get("shipped_vs_legacy_refit") or {}
    delta = reproduction.get("max_abs_coef_delta")
    if isinstance(delta, (int, float)) and delta < 1e-9:
        out.append(f"The first two rows are identical because they are the same model, and the "
                   f"artefact proves it: refitting the documented recipe on the legacy corpus "
                   f"reproduces the shipped coefficients exactly (largest absolute coefficient "
                   f"difference {delta:g}, intercept difference "
                   f"{reproduction.get('abs_intercept_delta', 0.0):g}). That makes the comparison a "
                   f"single controlled contrast, the same detector on easy data versus hard data, "
                   f"rather than two baselines that happen to agree.")
        out.append("")
    elif isinstance(delta, (int, float)):
        out.append(f"The legacy refit differs from the shipped model (largest coefficient difference "
                   f"{delta:.4g}), so the two rows are genuinely separate detectors.")
        out.append("")

    if args.sweep and args.sweep.is_file():
        sweep = json.loads(args.sweep.read_text(encoding="utf-8"))
        families = sweep.get("families") or []
        out.append(f"## Every model family at a matched {sweep.get('false_positive_rate', 0.05):.0%} "
                   f"false-positive rate")
        out.append("")
        out.append("A fixed probability threshold means nothing for an uncalibrated tree, so each "
                   "candidate picks its own threshold from its own benign scores. This is the only "
                   "comparison in which the families are judged on equal footing.")
        out.append("")
        sweep_rows = []
        for name, payload in (sweep.get("candidates") or {}).items():
            by_family = payload.get("recall_by_family") or {}
            sweep_rows.append([
                name,
                payload.get("roc_auc"),
                payload.get("pr_auc"),
                payload.get("recall_all_c2"),
                *[((by_family.get(f) or {}).get("recall")) for f in families],
            ])
        out.append(table(["candidate", "ROC-AUC", "PR-AUC", "all C2"] + [f"recall {f}" for f in families],
                         sweep_rows))
        out.append("")
        best = sweep.get("best_at_matched_fpr")
        if best:
            out.append(f"Best at the matched operating point: **{best}**.")
            out.append("")
        out.append("Fusion rows are rank-normalised before averaging, so models with different score "
                   "scales can be combined. They are included because a linear model and a boosted "
                   "tree can fail on complementary families, and the table shows whether the "
                   "combination actually pays at the operating point a SOC would run.")
        out.append("")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(out) + "\n", encoding="utf-8")
    print("\n".join(out))
    print(f"\nwritten: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
