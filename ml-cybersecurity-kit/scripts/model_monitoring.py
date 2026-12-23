"""Compare two score reports. Exit code: 0 stable, 1 review needed, 2 no result."""
from __future__ import annotations

import argparse
import math
from bisect import bisect_right
from statistics import mean

from common import KitError, number, read_csv, run

MIN_ROWS = 100


def scores(path, column: str) -> list[float]:
    rows = read_csv(path, [column])
    values = [number(r, column, i, -math.inf) for i, r in enumerate(rows, 2) if r[column] != ""]
    if len(values) < MIN_ROWS:
        raise KitError(f"{path} has {len(values)} scores; at least {MIN_ROWS} are needed to judge drift")
    if len(values) < len(rows):
        print(f"WARNING: {len(rows) - len(values)} of {len(rows)} rows in {path} have no score")
    return sorted(values)


def psi(base: list[float], current: list[float], bins: int = 10) -> float:
    """Population Stability Index. Both lists must be sorted."""
    edges = sorted({base[len(base) * i // bins] for i in range(1, bins)})

    def shares(values):
        counts = [0] * (len(edges) + 1)
        for v in values:
            counts[bisect_right(edges, v)] += 1
        return [max(c / len(values), 1e-4) for c in counts]

    return sum((c - b) * math.log(c / b) for b, c in zip(shares(base), shares(current)))


def compare(base: list[float], current: list[float]) -> dict[str, float]:
    p95 = lambda v: v[int(0.95 * (len(v) - 1))]
    return {"mean_change": mean(current) - mean(base), "p95_change": p95(current) - p95(base),
            "psi": psi(base, current)}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True)
    p.add_argument("--current", required=True)
    p.add_argument("--column", default="score", help='"unusualness" for the endpoint report')
    p.add_argument("--max-psi", type=float, default=0.25)
    p.add_argument("--max-mean-change", type=float, default=0.15)
    p.add_argument("--max-p95-change", type=float, default=0.20)
    a = p.parse_args()
    r = compare(scores(a.baseline, a.column), scores(a.current, a.column))
    limits = {"mean_change": a.max_mean_change, "p95_change": a.max_p95_change, "psi": a.max_psi}
    for name, value in r.items():
        print(f"{name:12s}{value:8.3f}  limit {limits[name]:.2f}  {'REVIEW' if abs(value) > limits[name] else 'ok'}")
    drift = any(abs(v) > limits[k] for k, v in r.items())
    print("DRIFT_REVIEW_REQUIRED" if drift else "DRIFT_OK")
    return int(drift)


if __name__ == "__main__":
    run(main)
