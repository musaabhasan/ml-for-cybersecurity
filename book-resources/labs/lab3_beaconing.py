"""Lab 3: find beaconing from timing alone, without decryption. (Chapter 8)"""
import numpy as np

from mlsec import beacon_times, human_times, regularity


def run(cutoff: float = 0.3, n: int = 300) -> dict:
    rng = np.random.default_rng(3)

    def flagged(make) -> float:
        return float(np.mean([regularity(make()) < cutoff for _ in range(n)]))

    out = {f"beacon, jitter {j:.0%}": flagged(lambda j=j: beacon_times(300, j, 24, rng))
           for j in (0.0, 0.2, 0.5, 0.9)}
    out["human browsing"] = flagged(lambda: human_times(12, 24, rng))
    out["benign software poller"] = flagged(lambda: beacon_times(900, 0.05, 24, rng))
    return out


if __name__ == "__main__":
    print("Share of host pairs flagged as clockwork-like (gap variation < 0.3)")
    for name, share in run().items():
        print(f"    {name:24s} {share:6.1%}")
