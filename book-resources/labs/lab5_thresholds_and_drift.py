"""Lab 5: alert economics, base rates, and drift. (Chapters 3 and 13)"""
import numpy as np

from mlsec import confusion, precision_recall, psi


def scores(n: int, base_rate: float, seed: int):
    """Detector scores in 0-1; malicious events score higher but overlap benign."""
    rng = np.random.default_rng(seed)
    y = rng.random(n) < base_rate
    return y, np.where(y, rng.beta(6, 2, n), rng.beta(2, 8, n))


def pick_threshold(y, s, alerts_cost: float, miss_cost: float) -> float:
    grid = np.linspace(0.05, 0.95, 91)
    cost = []
    for t in grid:
        c = confusion(y, s >= t)
        cost.append((c["tp"] + c["fp"]) * alerts_cost + c["fn"] * miss_cost)
    return float(grid[int(np.argmin(cost))])


def threshold_table() -> list[dict]:
    val, test = scores(200_000, 0.002, seed=1), scores(200_000, 0.002, seed=2)
    rows = []
    for miss_cost in (20, 200, 2000):       # one alert review costs 1 unit
        t = pick_threshold(*val, alerts_cost=1, miss_cost=miss_cost)
        flagged = test[1] >= t
        p, r = precision_recall(test[0], flagged)
        rows.append({"miss_cost": miss_cost, "threshold": t, "alerts": int(flagged.sum()),
                     "precision": p, "recall": r})
    return rows


def base_rate_table(threshold: float = 0.6) -> list[dict]:
    rows = []
    for rate in (0.5, 0.01, 0.001):
        y, s = scores(400_000, rate, seed=3)
        p, r = precision_recall(y, s >= threshold)
        rows.append({"base_rate": rate, "precision": p, "recall": r})
    return rows


def drift_example() -> dict:
    """A shape change that keeps the mean and p95 close, which defeats a simple monitor."""
    rng = np.random.default_rng(4)
    base = rng.beta(2, 5, 20_000)
    current = np.where(rng.random(20_000) < 0.5, rng.beta(12, 60, 20_000), rng.beta(12, 18, 20_000))
    mean_delta = float(current.mean() - base.mean())
    p95_delta = float(np.quantile(current, 0.95) - np.quantile(base, 0.95))
    return {"mean_delta": mean_delta, "p95_delta": p95_delta,
            "simple_monitor_alerts": abs(mean_delta) > 0.15 or abs(p95_delta) > 0.2,
            "psi": psi(base, current), "psi_no_change": psi(base, rng.beta(2, 5, 20_000))}


if __name__ == "__main__":
    print("Threshold chosen on validation data, measured on separate test data")
    for r in threshold_table():
        print("  miss costs {miss_cost:>4}x a review: threshold {threshold:.2f}, {alerts} alerts, "
              "precision {precision:.2f}, recall {recall:.2f}".format(**r))
    print("Same detector and threshold (0.60), different base rates")
    for r in base_rate_table():
        print("  base rate {base_rate:>6.1%}: precision {precision:.2f}, recall {recall:.2f}".format(**r))
    print("Drift that a simple monitor misses")
    print("  ", {k: round(v, 3) if isinstance(v, float) else v for k, v in drift_example().items()})
