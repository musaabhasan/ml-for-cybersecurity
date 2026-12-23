"""Lab 2: does a DGA detector generalise to a family it never saw? (Chapter 6)"""
import numpy as np

from mlsec import LogisticRegression, domain_names, lexical_features


def make(kinds: dict[str, int], seed: int):
    rng = np.random.default_rng(seed)
    names, kind_of = [], []
    for kind, n in kinds.items():
        names += domain_names(kind, n, rng)
        kind_of += [kind] * n
    kind_of = np.array(kind_of)
    return lexical_features(names), kind_of, np.char.startswith(kind_of, "dga").astype(float)


def run(threshold: float = 0.5) -> dict:
    test_x, test_kind, _ = make(
        {"benign_words": 1000, "benign_cdn": 1000, "dga_random": 1000, "dga_words": 1000}, seed=2)
    out = {}
    for name, kinds in {
        "trained on random-character family only":
            {"benign_words": 1500, "benign_cdn": 300, "dga_random": 1500},
        "trained on both families":
            {"benign_words": 1500, "benign_cdn": 300, "dga_random": 750, "dga_words": 750},
    }.items():
        x, _, y = make(kinds, seed=1)
        flagged = LogisticRegression().fit(x, y).predict(test_x) >= threshold
        out[name] = {str(k): float(flagged[test_kind == k].mean()) for k in np.unique(test_kind)}
    return out


if __name__ == "__main__":
    print("Share of each kind flagged (dga_* = recall, benign_* = false positive rate)")
    for name, r in run().items():
        print(name)
        for kind, share in r.items():
            print(f"    {kind:14s} {share:6.1%}")
