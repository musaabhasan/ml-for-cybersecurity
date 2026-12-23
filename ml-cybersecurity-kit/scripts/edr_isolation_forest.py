"""Score endpoint process windows against a clean baseline for the same host role.

Writes a review file. It never stops, isolates, or blocks anything.
"""
from __future__ import annotations

import argparse
import math
from statistics import median

from common import KIT, KitError, labels, number, rate, read_csv, report, run, write_csv

FEATURES = ["cpu_percent", "rss_mb", "vms_mb", "read_mb", "write_mb", "num_threads", "socket_count"]
MIN_BASELINE = 50


def features(rows: list[dict]) -> list[list[float]]:
    """Log scale, so that "twenty times the usual" counts, not "95 MB more"."""
    return [[math.log1p(number(r, f, i)) for f in FEATURES] for i, r in enumerate(rows, 2)]


def reason(row: dict, x: list[float], base: list[list[float]]) -> str:
    """Compare the feature furthest from its usual value with that value."""
    best = (-1.0, "")
    for j, name in enumerate(FEATURES):
        usual = median(b[j] for b in base)
        spread = median(abs(b[j] - usual) for b in base) or 0.1
        best = max(best, (abs(x[j] - usual) / spread,
                          f"{name} is {float(row[name]):g}; usual for {row['host_role']} is {math.expm1(usual):.3g}"))
    return best[1]


def score(baseline: list[dict], rows: list[dict], alert_rate: float) -> list[dict]:
    base_x, x = features(baseline), features(rows)      # checks every value first

    import numpy as np
    from sklearn.ensemble import IsolationForest

    out: list[dict] = [{} for _ in rows]
    for role in sorted({r["host_role"] for r in rows}):
        base = [v for v, r in zip(base_x, baseline) if r["host_role"] == role]
        index = [i for i, r in enumerate(rows) if r["host_role"] == role]
        if len(base) < MIN_BASELINE:
            for i in index:         # visible, never silently "normal"
                out[i] = {**rows[i], "unusualness": "", "review_status": "not_scored",
                          "reason": f"only {len(base)} baseline rows for role {role!r}; {MIN_BASELINE} needed"}
            continue
        model = IsolationForest(n_estimators=200, random_state=0).fit(base)
        usual = np.sort(-model.score_samples(base))
        found = -model.score_samples([x[i] for i in index])
        # Share of the role's own baseline that is less unusual than this row.
        rank = np.searchsorted(usual, found) / len(usual)
        for i, share in zip(index, rank):
            flagged = share >= 1 - alert_rate
            out[i] = {**rows[i], "unusualness": f"{share:.4f}",
                      "review_status": "review" if flagged else "normal",
                      "reason": reason(rows[i], x[i], base) if flagged else ""}
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", default=KIT / "data/process_baseline.csv", help="earlier, mostly clean period")
    p.add_argument("--input", default=KIT / "data/process_events.csv", help="new windows to score")
    p.add_argument("--output", default=KIT / "reports/edr_review.csv")
    p.add_argument("--alert-rate", type=rate, default=0.01, help="share of normal windows you accept as alerts")
    a = p.parse_args()

    columns = ["host", "host_role", "process_name", *FEATURES]
    rows = read_csv(a.input, columns)
    out = score(read_csv(a.baseline, columns), rows, a.alert_rate)
    write_csv(a.output, out)
    report(labels(rows), [r["review_status"] == "review" for r in out])
    skipped = sum(r["review_status"] == "not_scored" for r in out)
    if skipped == len(out):
        raise KitError("no row could be scored: the baseline covers none of these host roles")
    if skipped:
        print(f"WARNING: {skipped} rows were NOT scored. See the reason column.")
    return 0


if __name__ == "__main__":
    run(main)
