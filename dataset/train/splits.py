"""
Leakage-free split assignment for the Uncloak dataset.

Pure Python so it can be unit tested without scikit-learn. Every split is
grouped: a session, a host or an attack family never appears in two folds. This
is the property that makes the reported numbers meaningful, and it is the
property the legacy corpus could not guarantee because windows from the same
capture dominated several folds.
"""

from __future__ import annotations

import random
from collections import Counter, defaultdict
from typing import Any, Iterable, Sequence


def group_values(rows: Sequence[dict[str, Any]], field: str) -> list[str]:
    return [str(row.get(field) or "") for row in rows]


def group_kfold(
    rows: Sequence[dict[str, Any]],
    n_splits: int = 5,
    group_field: str = "session_id",
    seed: int = 42,
) -> list[tuple[list[int], list[int]]]:
    """
    Deterministic grouped K-fold.

    Groups are ordered by decreasing size and greedily assigned to the fold with
    the fewest rows, which keeps fold sizes close while never splitting a group.
    """
    if n_splits < 2:
        raise ValueError("n_splits must be at least 2")
    groups = group_values(rows, group_field)
    sizes = Counter(groups)
    if len(sizes) < n_splits:
        raise ValueError(f"{len(sizes)} distinct groups for {n_splits} folds, reduce n_splits")

    ordered = sorted(sizes.items(), key=lambda kv: (-kv[1], kv[0]))
    rng = random.Random(seed)
    rng.shuffle(ordered)
    ordered.sort(key=lambda kv: -kv[1])  # stable: ties keep the shuffled order

    fold_of_group: dict[str, int] = {}
    fold_rows = [0] * n_splits
    for group, size in ordered:
        target = min(range(n_splits), key=lambda idx: (fold_rows[idx], idx))
        fold_of_group[group] = target
        fold_rows[target] += size

    folds: list[tuple[list[int], list[int]]] = []
    index_of_group = defaultdict(list)
    for index, group in enumerate(groups):
        index_of_group[group].append(index)
    for fold in range(n_splits):
        test_idx: list[int] = []
        train_idx: list[int] = []
        for group, assigned in fold_of_group.items():
            (test_idx if assigned == fold else train_idx).extend(index_of_group[group])
        folds.append((sorted(train_idx), sorted(test_idx)))
    return folds


def stratified_group_kfold(
    rows: Sequence[dict[str, Any]],
    n_splits: int,
    group_field: str = "session_id",
    label_field: str = "label",
) -> list[tuple[list[int], list[int]]]:
    """
    Grouped K-fold that keeps both classes represented in every fold.

    Row-count balancing alone is not enough on a corpus with one long benign
    session and several short attacks: the smallest groups pile into one fold and
    the largest sits alone in another, so a fold can end up single-class. A
    single-class test fold makes ROC-AUC undefined and a single-class training
    fold makes a model impossible, which is what produced NaN metrics on the first
    three sessions.

    Groups are ordered by decreasing size, then assigned to the fold that most
    needs the class composition of that group, measured as squared deviation from
    a proportional quota per class. A session is still never split, so leakage
    properties are unchanged.
    """
    if n_splits < 2:
        raise ValueError("n_splits must be at least 2")
    groups = group_values(rows, group_field)
    index_of_group: dict[str, list[int]] = defaultdict(list)
    for index, group in enumerate(groups):
        index_of_group[group].append(index)
    if len(index_of_group) < n_splits:
        raise ValueError(f"{len(index_of_group)} distinct groups for {n_splits} folds, reduce n_splits")

    per_group = {
        group: Counter(int(rows[i].get(label_field, 0) or 0) for i in members)
        for group, members in index_of_group.items()
    }
    totals = Counter()
    for counts in per_group.values():
        totals.update(counts)
    quota = {cls: totals[cls] / n_splits for cls in totals}

    ordered = sorted(index_of_group, key=lambda g: (-len(index_of_group[g]), g))
    fold_counts = [Counter() for _ in range(n_splits)]
    fold_rows = [0] * n_splits
    fold_of_group: dict[str, int] = {}

    for group in ordered:
        counts = per_group[group]

        def cost(fold: int) -> tuple[float, int, int]:
            # Choose the fold whose total class-balance error improves the most.
            # Comparing raw projected error instead of the delta piles groups into
            # already-populated folds because an empty fold pays the full deficit
            # for both classes while a partly filled fold looks cheaper.
            before = 0.0
            after = 0.0
            for cls, need in quota.items():
                if need <= 0:
                    continue
                current = fold_counts[fold][cls]
                before += ((current / need) - 1.0) ** 2
                after += (((current + counts[cls]) / need) - 1.0) ** 2
            return (round(after - before, 9), fold_rows[fold], fold)

        target = min(range(n_splits), key=cost)
        fold_of_group[group] = target
        fold_counts[target].update(counts)
        fold_rows[target] += len(index_of_group[group])

    folds: list[tuple[list[int], list[int]]] = []
    for fold in range(n_splits):
        test_idx: list[int] = []
        train_idx: list[int] = []
        for group, assigned in fold_of_group.items():
            (test_idx if assigned == fold else train_idx).extend(index_of_group[group])
        folds.append((sorted(train_idx), sorted(test_idx)))
    return folds


def class_group_coverage(
    rows: Sequence[dict[str, Any]],
    group_field: str = "session_id",
    label_field: str = "label",
) -> dict[int, int]:
    """Counts how many distinct groups contain each class."""
    per_group: dict[str, set[int]] = defaultdict(set)
    for row in rows:
        per_group[str(row.get(group_field) or "")].add(int(row.get(label_field, 0) or 0))
    coverage: Counter = Counter()
    for classes in per_group.values():
        coverage.update(classes)
    return dict(coverage)


def feasible_stratified_folds(
    rows: Sequence[dict[str, Any]],
    requested: int,
    group_field: str = "session_id",
    label_field: str = "label",
) -> int:
    """
    Largest fold count that can still place every class in every fold.

    A class that exists in only two sessions cannot support more than two folds
    without one fold losing that class entirely, so the request is capped by the
    rarest class, not by the number of sessions. The floor of two is deliberate:
    one fold is not cross-validation, and the caller reports when even two folds
    cannot keep a class present.
    """
    per_group: dict[str, set[int]] = defaultdict(set)
    for row in rows:
        per_group[str(row.get(group_field) or "")].add(int(row.get(label_field, 0) or 0))
    distinct = len(per_group)
    per_class: Counter = Counter()
    for classes in per_group.values():
        per_class.update(classes)
    rarest = min(per_class.values()) if per_class else 0
    return max(2, min(requested, distinct, rarest))


def holdout_by_field(
    rows: Sequence[dict[str, Any]],
    field: str,
    values: Iterable[str],
) -> tuple[list[int], list[int]]:
    """Splits rows into (kept, held out) by exact match on ``field``."""
    wanted = {str(v) for v in values}
    kept: list[int] = []
    held: list[int] = []
    for index, row in enumerate(rows):
        (held if str(row.get(field) or "") in wanted else kept).append(index)
    return kept, held


def leave_one_out_by_field(
    rows: Sequence[dict[str, Any]],
    field: str,
) -> dict[str, tuple[list[int], list[int]]]:
    """Builds one (train, test) pair per distinct value of ``field``."""
    results: dict[str, tuple[list[int], list[int]]] = {}
    for value in sorted({str(row.get(field) or "") for row in rows}):
        kept, held = holdout_by_field(rows, field, [value])
        if held:
            results[value] = (kept, held)
    return results


def assert_no_group_leakage(
    rows: Sequence[dict[str, Any]],
    folds: Sequence[tuple[Sequence[int], Sequence[int]]],
    group_field: str = "session_id",
) -> None:
    """Raises when any group appears on both sides of a fold."""
    groups = group_values(rows, group_field)
    for fold_index, (train_idx, test_idx) in enumerate(folds):
        train_groups = {groups[i] for i in train_idx}
        test_groups = {groups[i] for i in test_idx}
        overlap = train_groups & test_groups
        if overlap:
            raise AssertionError(
                f"fold {fold_index} leaks groups across train/test: {sorted(overlap)[:5]}"
            )


def class_balance(rows: Sequence[dict[str, Any]], indices: Sequence[int]) -> dict[str, Any]:
    labels = Counter(int(rows[i]["label"]) for i in indices)
    total = max(1, len(indices))
    return {
        "rows": len(indices),
        "benign": labels.get(0, 0),
        "c2": labels.get(1, 0),
        "benign_share": round(labels.get(0, 0) / total, 4),
    }
