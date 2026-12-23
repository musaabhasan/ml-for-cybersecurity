"""Shared helpers. Every script fails loudly: exit code 2 means "no result"."""
from __future__ import annotations

import csv
import math
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]


class KitError(Exception):
    """A problem the user must fix before any result can be trusted."""


def run(main) -> None:
    try:
        code = main() or 0
    except KitError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        code = 2
    except ModuleNotFoundError as exc:
        print(f"ERROR: Python package {exc.name!r} is not installed. Nothing was scored. "
              "Run: pip install -r requirements.txt", file=sys.stderr)
        code = 2
    raise SystemExit(code)


def read_csv(path, required: list[str]) -> list[dict[str, str]]:
    path = Path(path)
    if not path.exists():
        raise KitError(f"{path} does not exist")
    with path.open(newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        raise KitError(f"{path} has no rows")
    missing = [c for c in required if c not in rows[0]]
    if missing:
        raise KitError(f"{path} is missing columns: {', '.join(missing)}")
    return rows


def write_csv(path, rows: list[dict]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {path}")


def number(row: dict, column: str, line: int, low: float = 0, high: float = math.inf) -> float:
    try:
        value = float(row[column])
    except (TypeError, ValueError):
        raise KitError(f"row {line}: {column} is {row[column]!r}, expected a number") from None
    if not low <= value <= high:        # also rejects NaN
        raise KitError(f"row {line}: {column} is {value}, expected {low} to {high}")
    return value


def labels(rows: list[dict], needed: bool = False) -> list[int] | None:
    """0/1 labels, or None when the file has none."""
    if "label" not in rows[0]:
        if needed:
            raise KitError("training data needs a label column with 0 or 1")
        return None
    values = [r["label"].strip() for r in rows]
    if set(values) - {"0", "1"}:
        raise KitError("label must be 0 or 1 in every row")
    if needed and len(set(values)) < 2:
        raise KitError("training data needs both harmless (0) and malicious (1) rows")
    return [int(v) for v in values]


def report(y: list[int] | None, flagged: list[bool]) -> None:
    print(f"Flagged for review: {sum(flagged)} of {len(flagged)}")
    if y is None:
        print("No label column, so precision and recall are unknown.")
        return
    tp = sum(a and b for a, b in zip(y, flagged))
    fp = sum(flagged) - tp
    print(f"Precision {tp / max(tp + fp, 1):.2f}  recall {tp / max(sum(y), 1):.2f}  "
          f"false positive rate {fp / max(len(y) - sum(y), 1):.3f}")


def threshold_for(model, x, y, max_fpr: float) -> float:
    """Lowest threshold that keeps false alarms under max_fpr on unseen folds.

    Uses only training data: each row is scored by a model that never saw it.
    """
    import numpy as np
    from sklearn.model_selection import StratifiedKFold, cross_val_predict

    if min(y.count(0), y.count(1)) < 5:
        raise KitError("training data needs at least 5 rows of each label")
    folds = StratifiedKFold(5, shuffle=True, random_state=0)
    p = cross_val_predict(model, x, y, cv=folds, method="predict_proba")[:, 1]
    harmless = np.sort(p[np.array(y) == 0])
    allowed = int(max_fpr * len(harmless))
    return float(np.nextafter(harmless[len(harmless) - 1 - allowed], 2))


def rate(text: str) -> float:
    import argparse
    value = float(text)
    if not 0 <= value < 1:
        raise argparse.ArgumentTypeError("must be at least 0 and below 1")
    return value
